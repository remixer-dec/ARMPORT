"""SR-C7 shipped function tables and offline instruction symbolization.

The emitter owns the complete instruction map while a build is being made.
This module turns that intermediate data into two deliberately different
products:

* a small function-range table suitable for a product runtime; and
* a build-ID-bound compressed link-kit map used by the offline symbolizer.

The product table never contains instruction records.  The link-kit map is
not a product input and may contain the exact instruction records needed to
recover a guest PC and instruction from a host PC.
"""

from __future__ import annotations

import gzip
from bisect import bisect_left
import json
import re
from collections import defaultdict
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Final

from elftools.elf.elffile import ELFFile
from elftools.elf.sections import SymbolTableSection

from .errors import InputError
from .io import read_json, read_jsonl, write_json
from .sr_decode import UnsupportedEncoding, decode


SR_SYMBOLIZER_SCHEMA_VERSION: Final = 1
SR_FUNCTION_TABLE_SCHEMA_VERSION: Final = 1
_SAFE_BUILD_ID = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]*$")


@dataclass(frozen=True, slots=True)
class FunctionRange:
    """One compact shipped function attribution range."""

    host_start: int
    host_end: int
    guest_entry: int
    function: str
    symbol: str

    def as_dict(self) -> dict[str, Any]:
        return {
            "host_start": self.host_start,
            "host_end": self.host_end,
            "guest_entry": self.guest_entry,
            "function": self.function,
            "symbol": self.symbol,
        }


def _positive_int(value: Any, field: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value < 0:
        raise InputError(f"SR_C7_MAP: {field} must be a non-negative integer")
    return value


def _entry_by_function(entries: Iterable[Mapping[str, Any]]) -> dict[str, int]:
    result: dict[str, int] = {}
    for entry in entries:
        if entry.get("kind") != "primary_function_entry":
            continue
        function = str(entry.get("function", ""))
        guest = _positive_int(entry.get("guest"), "guest")
        if not function:
            raise InputError("SR_C7_MAP: primary entry has no function")
        previous = result.get(function)
        if previous is not None and previous != guest:
            raise InputError(f"SR_C7_MAP: function has multiple primary entries: {function}")
        result[function] = guest
    return result


def build_function_table(
    records: Sequence[Mapping[str, Any]],
    entries: Iterable[Mapping[str, Any]] = (),
    *,
    validate_nonoverlap: bool = True,
) -> list[dict[str, Any]]:
    """Build and validate the compact function-level table.

    ``host_start`` and ``host_end`` retain the emitter's address basis.  The
    later linker records the basis used by the runtime; keeping the table
    generation independent of placement makes the result deterministic and
    lets the same table be checked before and after linking.
    """

    primary = _entry_by_function(entries)
    # Per function: host start/end bounds, symbol, outlined rows and declared
    # entries. Other rows are not retained, so a streamed map stays streamed.
    grouped: dict[str, list[Any]] = {}
    for record in records:
        function = str(record.get("function", ""))
        symbol = str(record.get("symbol", ""))
        if not function or not symbol:
            raise InputError("SR_C7_MAP: instruction record lacks function or symbol")
        start = _positive_int(record.get("host_start"), "host_start")
        end = _positive_int(record.get("host_end"), "host_end")
        if end <= start:
            raise InputError(f"SR_C7_MAP: empty instruction range in {function}")
        group = grouped.get(function)
        if group is None:
            group = grouped[function] = [start, end, symbol, [], []]
        elif group[2] != symbol:
            raise InputError(f"SR_C7_MAP: function has multiple symbols: {function}")
        group[0], group[1] = min(group[0], start), max(group[1], end)
        if record.get('engine_region', {}).get('outlined'):
            group[3].append(record)
        if record.get("function_entry") is not None:
            group[4].append(record["function_entry"])

    table: list[FunctionRange] = []
    for function, (start, end, symbol, outlined, function_entries) in grouped.items():
        from .sr_engine_observation import cold_extent
        end = max([end]+[cold_extent(item)[1] for item in outlined])
        guest_entry = primary.get(function)
        if guest_entry is None:
            values = {_positive_int(value, "function_entry") for value in function_entries}
            if len(values) != 1:
                raise InputError(f"SR_C7_MAP: no unique primary entry for {function}")
            guest_entry = values.pop()
        table.append(FunctionRange(start, end, guest_entry, function, symbol))

    table.sort(key=lambda item: (item.host_start, item.host_end, item.guest_entry))
    if validate_nonoverlap:
        for previous, current in zip(table, table[1:]):
            if current.host_start < previous.host_end:
                raise InputError(
                    "SR_C7_MAP: overlapping function ranges: "
                    f"{previous.function} and {current.function}"
                )
    return [item.as_dict() for item in table]


def render_function_table_assembly(
    table: Sequence[Mapping[str, Any]], *, label: str = "sr_function_map"
) -> str:
    """Render the compact C6-compatible four-word table for a link kit."""

    if not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", label):
        raise InputError("SR_C7_TABLE: invalid assembly label")
    lines = [
        ".arch armv8-a",
        ".section .sr_function_map,\"a\",%progbits",
        ".p2align 2",
        f".globl {label}_start",
        f"{label}_start:",
    ]
    for item in table:
        start = _positive_int(item.get("host_start"), "host_start")
        end = _positive_int(item.get("host_end"), "host_end")
        guest = _positive_int(item.get("guest_entry"), "guest_entry")
        if end <= start:
            raise InputError("SR_C7_TABLE: function range is empty")
        lines += [f".word 0x{start:08x}", f".word 0x{end - start:08x}",
                  f".word 0x{guest:08x}", ".word 0"]
    lines += [f".globl {label}_end", f"{label}_end:",
              f".size {label}_start, .-{label}_start", ".section .note.GNU-stack,\"\",%progbits"]
    return "\n".join(lines) + "\n"


def _instruction_record(record: Mapping[str, Any]) -> dict[str, Any]:
    fields = (
        "host_start", "host_end", "guest_pc", "rva", "isa", "size", "encoding",
        "instruction", "function", "symbol", "shared_tail",
        "engine_lowering",
        "fp_status_batch",
        "engine_region", "engine_reentry", "fp_status_liveness", "vfp_alignment",
    )
    result: dict[str, Any] = {}
    for field in fields:
        if field in record:
            result[field] = record[field]
    for field in ("host_start", "host_end", "guest_pc", "size"):
        if field in result:
            result[field] = _positive_int(result[field], field)
    if "host_start" not in result or "host_end" not in result:
        raise InputError("SR_C7_MAP: instruction record has no host range")
    if result["host_end"] <= result["host_start"]:
        raise InputError("SR_C7_MAP: instruction record has an empty host range")
    return result


def _load_library_records(library_dir: Path) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    map_path = library_dir / "sr-map.jsonl.gz"
    entries_path = library_dir / "entries.jsonl"
    if not map_path.is_file() or not entries_path.is_file():
        raise InputError(f"SR_C7_MAP: incomplete emitter output: {library_dir}")
    records = list(read_jsonl(map_path))
    entries = list(read_jsonl(entries_path))
    if not records:
        raise InputError(f"SR_C7_MAP: empty instruction map: {library_dir}")
    return records, entries


def _rebase_records_to_linked_image(
    records: Sequence[Mapping[str, Any]], image: Path,
) -> list[dict[str, Any]]:
    """Convert function-relative object offsets to linked ELF virtual offsets."""

    symbols: dict[str, int] = {}
    required_symbols = {str(record.get("symbol", "")) for record in records}
    try:
        with image.open("rb") as handle:
            elf = ELFFile(handle)
            for section in elf.iter_sections():
                if not isinstance(section, SymbolTableSection):
                    continue
                for symbol in section.iter_symbols():
                    name = str(symbol.name)
                    # Local ELF mapping symbols ($x/$d) legitimately repeat.
                    # Resolve only the function owners requested by the map;
                    # ambiguous definitions of those owners still fail closed.
                    if name in required_symbols and symbol["st_shndx"] != "SHN_UNDEF":
                        value = int(symbol["st_value"])
                        old = symbols.get(name)
                        if old is not None and old != value:
                            raise InputError(
                                f"SR_C7_MAP: linked image has duplicate symbol: {name}"
                            )
                        symbols[name] = value
    except OSError as failure:
        raise InputError(f"SR_C7_MAP: cannot read linked image: {image}") from failure

    rebased: list[dict[str, Any]] = []
    for record in records:
        symbol = str(record.get("symbol", ""))
        if symbol not in symbols:
            raise InputError(f"SR_C7_MAP: linked image lacks function symbol: {symbol}")
        value = symbols[symbol]
        item = dict(record)
        item["host_start"] = int(record["host_start"]) + value
        item["host_end"] = int(record["host_end"]) + value
        rebased.append(item)
    return rebased


def _linked_trap_stubs(image: Path, records: Sequence[Mapping[str, Any]]) -> list[dict[str, Any]]:
    """Bind unmapped BRK trailers only when their literal names an owned source PC.

    This adds diagnostic records separately from instruction coverage. A forged
    guest field in a log cannot create an attribution; the linked bytes and the
    ordinary source map must establish it independently.
    """
    from .sr_contract import get_sr_contract
    from .sr_template_core import trap_immediate

    contract = get_sr_contract()
    codes = {trap_immediate(name, contract): name for name in contract['traps']['registry']}
    grouped = defaultdict(list)
    for record in records:
        grouped[record['symbol']].append(record)
    result = []
    with image.open('rb') as handle:
        elf = ELFFile(handle)
        table = elf.get_section_by_name('.symtab')
        if table is None:
            raise InputError('SR_C7_MAP: trap stub audit requires ELF symbols')
        symbols = {s.name:s for s in table.iter_symbols() if s.name in grouped
                   and s['st_info']['type']=='STT_FUNC' and isinstance(s['st_shndx'],int)}
        sections = {}
        for name, rows in grouped.items():
            if name not in symbols:
                raise InputError('SR_C7_MAP: trap stub owner missing')
            symbol = symbols[name]
            section_index = symbol['st_shndx']
            if section_index not in sections:
                section = elf.get_section(section_index)
                sections[section_index] = (section, section.data())
            section, section_data = sections[section_index]
            if not int(section['sh_flags']) & 4:
                raise InputError('SR_C7_MAP: trap owner is not executable')
            start, size = int(symbol['st_value']), int(symbol['st_size'])
            relative = start-int(section['sh_addr'])
            data = section_data[relative:relative+size]
            if len(data)!=size:
                raise InputError('SR_C7_MAP: trap owner exceeds its section')
            source = {r['guest_pc']:r for r in rows}
            from .sr_engine_observation import observation_records
            intervals = sorted((span['host_start'],span['host_end'])
                for r in rows for span in observation_records(r))
            cursor = start
            gaps = []
            for low, high in intervals:
                if not start <= low < high <= start+size:
                    raise InputError('SR_C7_MAP: source map exceeds ELF owner')
                if cursor < low:gaps.append((cursor,low))
                cursor = max(cursor,high)
            if cursor < start+size:gaps.append((cursor,start+size))
            for low, high in gaps:
                for pc in range((low+3)&~3,high-7,4):
                    offset = pc-start
                    word = int.from_bytes(data[offset:offset+4],'little')
                    code = (word>>5)&0xffff
                    if word & 0xffe0001f != 0xd4200000 or code not in codes:
                        continue
                    guest = int.from_bytes(data[offset+4:offset+8],'little')
                    record = source.get(guest)
                    if record is None:
                        continue
                    result.append(dict(host_start=pc,host_end=pc+4,symbol=name,
                        function=record['function'],guest_pc=guest,isa=record['isa'],
                        instruction=record['instruction'],encoding=record['encoding'],trap_code=codes[code]))
    result.sort(key=lambda r:r['host_start'])
    if any(a['host_end']>b['host_start'] for a,b in zip(result,result[1:])):
        raise InputError('SR_C7_MAP: linked trap stubs overlap')
    return result


def write_symbolizer_artifact(
    libraries: Mapping[str, Path],
    output_dir: Path,
    *,
    build_id: str,
    linked_images: Mapping[str, Path] | None = None,
    include_trap_stubs: bool = False,
) -> dict[str, Any]:
    """Write the deterministic build-ID-named offline map artifact."""

    if not _SAFE_BUILD_ID.fullmatch(build_id):
        raise InputError("SR_C7_MAP: build ID must be a safe filename component")
    if not libraries:
        raise InputError("SR_C7_MAP: at least one library is required")
    output_dir.mkdir(parents=True, exist_ok=True)
    library_records: list[dict[str, Any]] = []
    size_rows: list[tuple[str, int, int]] = []
    product_audits: list[dict[str, Any]] = []
    for name, library_dir in sorted(libraries.items()):
        records, entries = _load_library_records(Path(library_dir))
        if linked_images:
            image = linked_images.get(name)
            if image is None:
                raise InputError(f"SR_C7_MAP: no linked image supplied for {name}")
            records = _rebase_records_to_linked_image(records, image)
            audit = audit_product_instruction_map(image)
            if audit["decision"] != "PASS":
                raise InputError(f"SR_C7_MAP: product image still carries .sr_map: {name}")
            product_audits.append(audit)
        normalized = [_instruction_record(record) for record in records]
        normalized.sort(key=lambda item: (item["host_start"], item["host_end"], item["guest_pc"]))
        function_table = build_function_table(
            records,
            entries,
            validate_nonoverlap=bool(linked_images),
        )
        library_record = {
            "library": name,
            "address_basis": "linked_elf_virtual_address" if linked_images
            else "function_object_relative",
            "functions": function_table,
            "instructions": normalized,
        }
        summary_path = Path(library_dir) / 'emit-summary.json'
        if summary_path.is_file():
            summary = read_json(summary_path)
            for key in ('engine_lowering', 'fp_status_liveness', 'vfp_alignment'):
                if summary.get(key) is not None:
                    library_record[key] = summary[key]
        if include_trap_stubs:
            if not linked_images:
                raise InputError("SR_C7_MAP: trap stubs require a linked image")
            library_record["trap_stubs"] = _linked_trap_stubs(linked_images[name], records)
        if linked_images:
            with linked_images[name].open("rb") as handle:
                elf = ELFFile(handle)
                anchors = {int(symbol["st_value"]) for section in elf.iter_sections()
                           if isinstance(section, SymbolTableSection)
                           for symbol in section.iter_symbols()
                           if symbol.name == "sr_library_tables_anchor" and
                           symbol["st_shndx"] != "SHN_UNDEF"}
            if len(anchors) > 1:
                raise InputError(f"SR_C7_MAP: ambiguous runtime table anchor: {name}")
            if anchors:
                library_record["runtime_table_anchor"] = anchors.pop()
            library_record["native_symbols"] = _linked_native_symbols(
                linked_images[name], excluded={item["symbol"] for item in function_table})
        library_records.append(library_record)
        size_rows.append((name, len(normalized), len(function_table)))

    artifact = {
        "schema": "armport_sr_symbolizer_v1",
        "schema_version": SR_SYMBOLIZER_SCHEMA_VERSION,
        "build_id": build_id,
        "libraries": library_records,
    }
    path = output_dir / f"sr-map-{build_id}.json.gz"
    with gzip.GzipFile(path, "wb", mtime=0) as handle:
        handle.write((json.dumps(artifact, sort_keys=True, separators=(",", ":")) + "\n").encode())
    write_json(output_dir / "sr-function-table.json", {
        "schema": "armport_sr_function_table_v1",
        "schema_version": SR_FUNCTION_TABLE_SCHEMA_VERSION,
        "build_id": build_id,
        "libraries": [
            {"library": item["library"], "functions": item["functions"]}
            for item in library_records
        ],
    })
    (output_dir / "sr-function-table.S").write_text(
        "\n".join(
            render_function_table_assembly(item["functions"], label=(
                "sr_function_map_" + re.sub(r"[^A-Za-z0-9_]", "_", item["library"])
            ))
            for item in library_records
        ),
        encoding="utf-8",
    )
    size_lines = [
        "schema\tarmport_sr_c7_size_v1",
        "library\tinstructions\tlegacy_sr_map_bytes\tshipped_function_table_bytes\tproduct_instruction_map_bytes",
    ]
    for name, instructions, functions in size_rows:
        size_lines.append(
            f"{name}\t{instructions}\t{instructions * 20}\t{functions * 16}\t0"
        )
    size_lines.append(
        "total\t%d\t%d\t%d\t0" % (
            sum(item[1] for item in size_rows),
            sum(item[1] for item in size_rows) * 20,
            sum(item[2] for item in size_rows) * 16,
        )
    )
    (output_dir / "sr-c7-size-report.tsv").write_text(
        "\n".join(size_lines) + "\n", encoding="utf-8"
    )
    return {
        "decision": "PASS",
        "build_id": build_id,
        "libraries": len(library_records),
        "functions": sum(len(item["functions"]) for item in library_records),
        "instructions": sum(len(item["instructions"]) for item in library_records),
        "artifact": str(path),
        "product_instruction_map": "not_shipped",
        "link_kit_bytes": path.stat().st_size,
        "function_table_bytes": (output_dir / "sr-function-table.json").stat().st_size,
        "size_report": str(output_dir / "sr-c7-size-report.tsv"),
        "product_audits": product_audits,
    }


def load_symbolizer_artifact(path: Path) -> dict[str, Any]:
    try:
        with gzip.open(path, "rt", encoding="utf-8") as handle:
            value = json.load(handle)
    except (OSError, json.JSONDecodeError) as failure:
        raise InputError(f"SR_C7_SYMBOLIZE: cannot read map artifact: {path}") from failure
    if (
        not isinstance(value, dict)
        or value.get("schema") != "armport_sr_symbolizer_v1"
        or value.get("schema_version") != SR_SYMBOLIZER_SCHEMA_VERSION
        or not isinstance(value.get("libraries"), list)
    ):
        raise InputError("SR_C7_SYMBOLIZE: unsupported map artifact")
    return value


def _library_map(artifact: Mapping[str, Any], library: str) -> Mapping[str, Any]:
    for value in artifact["libraries"]:
        if isinstance(value, dict) and value.get("library") == library:
            return value
    raise InputError(f"SR_C7_SYMBOLIZE: library is absent from map: {library}")


def symbolize_pc(
    artifact: Mapping[str, Any],
    *,
    library: str,
    pc: int,
    load_base: int = 0,
    runtime_anchor_relative: bool = False,
    guest_lr: int | None = None,
) -> dict[str, Any]:
    """Resolve one absolute or load-relative host PC from a link-kit map."""

    if (pc < 0 and not runtime_anchor_relative) or load_base < 0:
        raise InputError("SR_C7_SYMBOLIZE: PC and load base must be non-negative")
    if artifact.get("schema_version") != SR_SYMBOLIZER_SCHEMA_VERSION:
        raise InputError("SR_C7_SYMBOLIZE: unsupported map version")
    library_map = _library_map(artifact, library)
    if runtime_anchor_relative:
        anchor = library_map.get("runtime_table_anchor")
        if (load_base != 0 or library_map.get("address_basis") != "linked_elf_virtual_address"
                or type(anchor) is not int or anchor < 0):
            raise InputError("SR_C7_SYMBOLIZE: runtime offset requires a bound linked-image anchor")
        host_offset = anchor + pc
    else:
        host_offset = pc - load_base
    if host_offset < 0:
        raise InputError("SR_C7_SYMBOLIZE: PC precedes the library load base")
    functions = library_map.get("functions", [])
    stubs = [item for item in library_map.get("trap_stubs", [])
             if item["host_start"] <= host_offset < item["host_end"]]
    if len(stubs) > 1:
        raise InputError("SR_C7_SYMBOLIZE: ambiguous linked trap stub")
    if stubs:
        stub = stubs[0]
        owners = [item for item in functions if item["symbol"] == stub["symbol"]]
        if len(owners) != 1 or owners[0]["function"] != stub["function"]:
            raise InputError("SR_C7_SYMBOLIZE: trap stub has no unique source owner")
        owner = owners[0]
        return dict(schema="armport_sr_symbolized_pc_v1", build_id=artifact["build_id"],
            library=library, host_pc=pc, host_offset=host_offset,
            function=owner["function"], function_symbol=owner["symbol"],
            guest_entry=owner["guest_entry"], guest_pc=stub["guest_pc"],
            isa=stub["isa"], instruction=stub["instruction"], encoding=stub["encoding"],
            source="linked_out_of_line_brk", trap_code=stub["trap_code"])
    owners = [item for item in functions if item["host_start"] <= host_offset < item["host_end"]]
    if not owners:
        native = [item for item in library_map.get("native_symbols", [])
                  if item["host_start"] <= host_offset < item["host_end"]]
        spans = {(item["host_start"], item["host_end"]) for item in native}
        if len(spans) != 1:
            raise InputError("SR_C7_SYMBOLIZE: native PC is outside or ambiguous in linked ELF symbols")
        result = dict(schema="armport_sr_symbolized_pc_v1", build_id=artifact["build_id"],
                      library=library, host_pc=pc, host_offset=host_offset,
                      source="linked_native_symbol", native_symbol=sorted(item["symbol"] for item in native)[0],
                      native_aliases=sorted(item["symbol"] for item in native), guest_pc=None,
                      guest_call_site_status="UNAVAILABLE")
        if guest_lr is not None:
            if type(guest_lr) is not int or not 0 < guest_lr <= 0xffffffff:
                raise InputError("SR_C7_SYMBOLIZE: invalid guest return address")
            return_pc = guest_lr & ~1
            calls = [item for item in library_map.get("instructions", [])
                     if item.get("instruction") in {"bl", "blx"}
                     and item.get("isa", "").startswith("T") == bool(guest_lr & 1)
                     and item.get("guest_pc", -1) + item.get("size", 0) == return_pc]
            unique = {(item["guest_pc"], item["function"], item["symbol"]) for item in calls}
            if len(unique) != 1:
                raise InputError("SR_C7_SYMBOLIZE: guest return address has no unique mapped call instruction")
            call = calls[0]
            result.update(guest_pc=call["guest_pc"], function=call["function"],
                          function_symbol=call["symbol"], instruction=call["instruction"],
                          isa=call["isa"], guest_lr=guest_lr, guest_call_site_status="MAPPED_RETURN_SITE")
        return result
    if len(owners) != 1:
        raise InputError(
            "SR_C7_SYMBOLIZE: PC is outside or ambiguous in the function table"
        )
    owner = owners[0]
    from .sr_engine_observation import observation_records
    instructions = [
        item for row in library_map.get("instructions", [])
        for item in (observation_records(row) if 'rva' in row else (row,))
        if item["host_start"] <= host_offset < item["host_end"]
    ]
    if len(instructions) != 1:
        raise InputError(
            "SR_C7_SYMBOLIZE: exact instruction is unavailable; use a diagnostic map"
        )
    instruction = dict(instructions[0])
    result = {
        "schema": "armport_sr_symbolized_pc_v1",
        "build_id": artifact["build_id"],
        "library": library,
        "host_pc": pc,
        "host_offset": host_offset,
        "function": owner["function"],
        "function_symbol": owner["symbol"],
        "guest_entry": owner["guest_entry"],
        "guest_pc": instruction.get("guest_pc"),
        "isa": instruction.get("isa"),
        "instruction": instruction.get("instruction"),
        "encoding": instruction.get("encoding"),
    }
    return result


def _linked_native_symbols(image: Path, *, excluded: set[str] | None = None) -> list[dict[str, Any]]:
    """Exact executable STT_FUNC extents; never infer zero-size/nearest owners."""
    rows = set()
    with image.open("rb") as handle:
        elf = ELFFile(handle)
        for table in elf.iter_sections():
            if not isinstance(table, SymbolTableSection):
                continue
            for symbol in table.iter_symbols():
                index = symbol["st_shndx"]
                if symbol["st_info"]["type"] != "STT_FUNC" or not isinstance(index, int):
                    continue
                section = elf.get_section(index)
                start, size = int(symbol["st_value"]), int(symbol["st_size"])
                if (size <= 0 or not int(section["sh_flags"]) & 4
                        or not int(section["sh_addr"]) <= start < start + size <= int(section["sh_addr"]) + int(section["sh_size"])):
                    continue
                rows.add((start, start + size, symbol.name))
    # A gap/trailer in translated code remains fail-closed even when a native
    # alias names the same bytes. Native attribution never fills source-map holes.
    rejected = []
    for start, end in sorted((start, end) for start, end, symbol in rows if symbol in (excluded or set())):
        if rejected and start <= rejected[-1][1]:
            rejected[-1] = (rejected[-1][0], max(end, rejected[-1][1]))
        else:
            rejected.append((start, end))
    rejected_ends = [end for start, end in rejected]
    def overlaps(start, end):
        index = bisect_left(rejected_ends, start + 1)
        return index < len(rejected) and rejected[index][0] < end
    return [dict(host_start=start, host_end=end, symbol=symbol) for start, end, symbol in sorted(rows)
            if not overlaps(start, end)]


def instruction_label(isa: str, encoding: bytes, address: int) -> str:
    """Return a stable human-readable guest instruction label."""

    try:
        decoded = decode(isa, encoding, address)
        return decoded.mnemonic
    except (UnsupportedEncoding, ValueError):
        return f"unknown[{encoding.hex()}]"


def audit_product_instruction_map(image: Path) -> dict[str, Any]:
    """Verify that a linked product ELF does not carry the full instruction map."""

    try:
        with image.open("rb") as handle:
            elf = ELFFile(handle)
            present = [section.name for section in elf.iter_sections()
                       if section.name == ".sr_map"]
    except OSError as failure:
        raise InputError(f"SR_C7_AUDIT: cannot read product ELF: {image}") from failure
    return {
        "decision": "PASS" if not present else "FAIL",
        "image": str(image),
        "instruction_map_sections": len(present),
        "product_instruction_map": "absent" if not present else "present",
    }

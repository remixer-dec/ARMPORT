"""SR-C5 module assembly and per-library runtime tables.

Renders one library's ``struct sr_runtime_tables`` (runtime ABI v2) as
AArch64 assembly from SR-B1 output and SR-C2 prelinked images.  Every host
address is a link-time PC-relative difference against an anchor in the same
section, so the table is position independent and needs no dynamic
relocations beyond its pointers.

Dispatch entries cover every ``sr_f_*`` entry (FUNCTION), every SR-C4 landing
pad (LANDING, lookup only), and the importing library's generated trampoline
slots. A product owner may contain more than one translated emission, but
each emission and each trampoline still has exactly one declared owner.
"""

from __future__ import annotations

import gzip
import json
import os
import platform
import re
import shutil
import subprocess
import time
from collections import Counter
from collections.abc import Callable, Mapping, Sequence
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Final

from elftools.elf.elffile import ELFFile

from .errors import InputError, ToolchainError
from .io import read_json, read_jsonl, stable_digest, tree_identity, write_json
from .sr_code_coverage import require_complete, require_translated_code
from .sr_thunkgen import load_thunk_plan
from .sr_product import (exports_translated_entries, image_guest_code, load_product_profile, profile_from_manifest,
                         product_link_order, render_android_product_config,
                         render_product_version_script, safe_library_name,
                         validate_product_profile)


SR_RUNTIME_ABI_VERSION: Final = 3
SR_WINDOW_GRANULE: Final = 0x1_0000
SR_ISA_ARM: Final = 1
SR_ISA_THUMB: Final = 2
SR_DISPATCH_FUNCTION: Final = 1
SR_DISPATCH_CODE_POINTER: Final = 2
SR_DISPATCH_TRAMPOLINE: Final = 3
SR_DISPATCH_LANDING: Final = 4
_ISA_CODES: Final = {"A32": 1, "T16": 2, "T32": 3}
_SAFE_SYMBOL: Final = re.compile(r"^[A-Za-z_.$][A-Za-z0-9_.$]*$")


def _module_progress(
    callback: Callable[[Mapping[str, Any]], object] | None,
    *,
    started: float,
    stage: str = "sr-c5-module",
    phase: str,
    progress: float,
    completed: int = 0,
    total: int = 0,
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
        "cpus_active": 1,
        "cpus_total": 1,
    })


@dataclass(frozen=True, slots=True)
class ModuleImage:
    """One prelinked guest image (SR-C2 ``.srimg`` and its source ELF)."""

    name: str
    srimg: Path
    source: Path
    guest_base: int
    # Product image policy (sr_image_sparse): "omit_loader" embeds the image
    # without its loader tables, "omit" also without translated
    # instruction bytes (needs emit_dir).
    emit_dir: Path | None = None
    guest_code: str = "embed"
    # Functions the project ships without, as symbols or 0x addresses.
    accepted_untranslated: tuple[str, ...] = ()


@dataclass(frozen=True, slots=True)
class ModuleBoundary:
    """One byte range materialized in the guest boundary region."""

    path: Path
    guest_base: int
    # 8-byte import slots lent to the importer whose data holds their address
    # (see _address_taken_import_slots); the owner's ranges skip them.
    lent: tuple[int, ...] = ()


@dataclass(frozen=True, slots=True)
class ModuleTrampoline:
    """One importer-owned guest slot dispatched to a generated host thunk."""

    guest: int
    host_symbol: str
    size: int = 8
    isa_mask: int = SR_ISA_ARM


@dataclass(frozen=True, slots=True)
class ModuleLibrary:
    name: str
    emit_dir: Path                    # SR-B1 library directory
    images: tuple[ModuleImage, ...]
    dependencies: tuple[str, ...] = ()
    host_map: bool = False            # embed the per-instruction map (diagnostic)
    extra_ranges: tuple[tuple[int, int], ...] = field(default=())
    emit_dirs: tuple[Path, ...] = field(default=())
    trampolines: tuple[ModuleTrampoline, ...] = field(default=())
    boundary: ModuleBoundary | None = None


@dataclass(frozen=True, slots=True)
class ProductModuleInputs:
    """Accepted artifacts and a supplied product's ownership/layout contract."""

    product: Mapping[str, Any]
    images: Mapping[str, Mapping[str, Path]]
    prelink_dir: Path
    boundary_ledger: Path
    thunk_kit: Path
    build_id: str
    function_layout_profiles: Mapping[str, Path] = field(default_factory=dict)
    accepted_untranslated: Mapping[str, tuple[str, ...]] = field(default_factory=dict)


def load_product_module_inputs(path: Path) -> ProductModuleInputs:
    """Load the explicit, path-only ``armport sr build`` input contract."""

    data = read_json(path)
    if data.get("schema") not in {"armport_sr_c5_build_config_v1", "armport_sr_c5_build_config_v2"}:
        raise InputError("SR_MODULE_CONFIG: schema differs")
    fields = ("prelink_dir", "boundary_ledger", "thunk_kit", "build_id")
    if any(not isinstance(data.get(name), str) or not data[name] for name in fields):
        raise InputError("SR_MODULE_CONFIG: required string field is missing")
    # Relative paths resolve against the config, or an explicit "relative_to"
    # (pipeline-rendered configs live in run directories, inputs in the repo).
    base = path.resolve().parent
    if "relative_to" in data:
        if not isinstance(data["relative_to"], str) or not Path(data["relative_to"]).is_absolute():
            raise InputError("SR_MODULE_CONFIG: relative_to must be an absolute path")
        base = Path(data["relative_to"])

    def resolve_value(text: str) -> Path:
        value = Path(text)
        return value if value.is_absolute() else (base / value).resolve()

    def resolve(name: str) -> Path:
        if not isinstance(data.get(name), str) or not data[name]:
            raise InputError(f"SR_MODULE_CONFIG: required path field {name} is missing")
        return resolve_value(data[name])

    product = load_product_profile(resolve("product_profile")) if "product_profile" in data else load_product_profile()
    images: dict[str, dict[str, Path]] = {}
    if data["schema"] == "armport_sr_c5_build_config_v2":
        if "product_profile" not in data:
            raise InputError("SR_MODULE_CONFIG: v2 requires product_profile")
        records = data.get("images")
        if not isinstance(records, dict) or set(records) != {v["name"] for v in product["images"]}:
            raise InputError("SR_MODULE_CONFIG: image set differs from profile")
        for name, item in records.items():
            if (not isinstance(item, dict) or any(not isinstance(item.get(v), str) or not item[v]
                                                for v in ("source", "emit_dir", "srimg"))):
                raise InputError("SR_MODULE_CONFIG: invalid image artifact paths")
            images[name] = {v: resolve_value(item[v]) for v in ("source", "emit_dir", "srimg")}
    else:
        bindings = product.get("legacy_inputs", {})
        if set(bindings) != {v["name"] for v in product["images"]}:
            raise InputError("SR_MODULE_CONFIG: profile has no legacy input adapter")
        for name, item in bindings.items():
            images[name] = {
                "source": resolve(item["source"]),
                "emit_dir": resolve(item["emit_root"]) / item["emit_child"],
                "srimg": resolve("prelink_dir") / f"{name}.srimg",
            }
    layout_profiles = data.get('function_layout_profiles', {})
    if (not isinstance(layout_profiles, dict) or not set(layout_profiles) <= set(images)
            or any(not isinstance(value, str) or not value for value in layout_profiles.values())):
        raise InputError('SR_MODULE_CONFIG: invalid function layout profiles')
    accepted = data.get('accepted_untranslated', {})
    if (not isinstance(accepted, dict) or not set(accepted) <= set(images)
            or any(not isinstance(value, str) for value in accepted.values())):
        raise InputError('SR_MODULE_CONFIG: invalid accepted_untranslated')
    return ProductModuleInputs(
        product=product,
        images=images,
        prelink_dir=resolve("prelink_dir"),
        boundary_ledger=resolve("boundary_ledger"),
        thunk_kit=resolve("thunk_kit"),
        build_id=str(data["build_id"]),
        function_layout_profiles={name: resolve_value(value) for name, value in layout_profiles.items()},
        accepted_untranslated={name: tuple(filter(None, value.split(',')))
                               for name, value in accepted.items()},
    )


def _granule(value: int) -> int:
    return (value + SR_WINDOW_GRANULE - 1) & ~(SR_WINDOW_GRANULE - 1)


def _image_facts(image: ModuleImage) -> dict[str, int]:
    manifest = read_json(image.srimg.with_name(image.srimg.name + ".json"))
    if int(manifest["guest_base"]) != image.guest_base:
        raise InputError(f"SR_MODULE_IMAGE: {image.name} base differs from its prelink")
    span = max(int(item["rva"]) + int(item["memsz"]) for item in manifest["segments"])
    data = image.srimg.read_bytes()
    if len(data) > span:
        raise InputError(f"SR_MODULE_IMAGE: {image.name} image exceeds its span")
    byte_count = len(data.rstrip(b"\0"))
    facts = {"span": span, "byte_count": byte_count, "init_function": 0, "init_array": 0,
             "init_array_count": 0, "exidx": 0, "exidx_count": 0}
    with image.source.open("rb") as handle:
        elf = ELFFile(handle)
        for segment in elf.iter_segments():
            if segment["p_type"] == "PT_ARM_EXIDX":
                facts["exidx"] = image.guest_base + int(segment["p_vaddr"])
                facts["exidx_count"] = int(segment["p_memsz"]) // 8
        dynamic = elf.get_section_by_name(".dynamic")
        tags = {str(tag.entry.d_tag): int(tag.entry.d_val)
                for tag in dynamic.iter_tags()} if dynamic is not None else {}
    if "DT_INIT" in tags:
        facts["init_function"] = image.guest_base + tags["DT_INIT"]
    if "DT_INIT_ARRAY" in tags:
        facts["init_array"] = image.guest_base + tags["DT_INIT_ARRAY"]
        facts["init_array_count"] = tags.get("DT_INIT_ARRAYSZ", 0) // 4
    return facts


def _dispatch_rows(emit_dirs: Sequence[Path]) -> list[tuple[int, int, int, str]]:
    """(guest, isa_mask, kind, host expression) sorted by guest."""

    rows: dict[int, tuple[int, int, int, str]] = {}
    for emit_dir in emit_dirs:
        for record in read_jsonl(emit_dir / "entries.jsonl"):
            symbol = str(record["symbol"])
            if not symbol.startswith("sr_f_"):
                continue
            guest = int(record["guest"]) & ~1
            isa = SR_ISA_THUMB if record["mode"] == "thumb" else SR_ISA_ARM
            if guest in rows:
                raise InputError(f"SR_MODULE_DISPATCH: duplicate entry 0x{guest:x}")
            rows[guest] = (guest, isa, SR_DISPATCH_FUNCTION, symbol)
        pads_path = emit_dir / "landing-pads.jsonl"
        if pads_path.is_file():
            pads = read_jsonl(pads_path)
            starts: dict[tuple[str, int], int] = {}
            wanted = {(str(row["symbol"]), int(row["rva"])) for row in pads}
            with gzip.open(emit_dir / "sr-map.jsonl.gz", "rt", encoding="utf-8") as handle:
                for line in handle:
                    record = json.loads(line)
                    key = (str(record["symbol"]), int(record["rva"]))
                    if key in wanted:
                        starts[key] = int(record["host_start"])
            for row in pads:
                key = (str(row["symbol"]), int(row["rva"]))
                guest = int(row["guest"]) & ~1
                if key not in starts:
                    raise InputError(f"SR_MODULE_DISPATCH: pad 0x{guest:x} has no host range")
                if guest in rows:
                    raise InputError(f"SR_MODULE_DISPATCH: pad 0x{guest:x} is also an entry")
                isa = SR_ISA_THUMB if int(row["target"]) & 1 else SR_ISA_ARM
                rows[guest] = (guest, isa, SR_DISPATCH_LANDING, f"{key[0]} + {starts[key]}")
    return [rows[key] for key in sorted(rows)]


def _add_trampolines(
    rows: Sequence[tuple[int, int, int, str]],
    trampolines: Sequence[ModuleTrampoline],
) -> list[tuple[int, int, int, str]]:
    result = {row[0]: row for row in rows}
    for item in trampolines:
        guest = item.guest & ~1
        if item.guest != guest or item.size <= 0 or item.isa_mask not in {
            SR_ISA_ARM, SR_ISA_THUMB, SR_ISA_ARM | SR_ISA_THUMB,
        }:
            raise InputError("SR_MODULE_TRAMPOLINE: malformed guest slot")
        if guest in result:
            raise InputError(f"SR_MODULE_DISPATCH: duplicate entry 0x{guest:x}")
        result[guest] = (
            guest, item.isa_mask, SR_DISPATCH_TRAMPOLINE, item.host_symbol,
        )
    return [result[key] for key in sorted(result)]


def _boundary_ranges(boundary: ModuleBoundary, size: int,
                     own_slots: frozenset[int] = frozenset()) -> list[tuple[int, int]]:
    """The boundary span minus its lent slots.  The runtime requires the
    owner to keep the span's first and last byte, so slots lent to another
    library are interior; the owner's own lent slots return as its trampoline
    ranges and may sit at either edge."""
    low, high = boundary.guest_base, boundary.guest_base + size
    ranges, start = [], low
    for slot in sorted(set(boundary.lent)):
        edge = not low < slot or slot + 8 >= high
        if slot % 8 or slot < low or slot + 8 > high or (edge and slot not in own_slots):
            raise InputError("SR_MODULE_IMPORT_ADDRESS: lent slot is not interior to the boundary")
        if slot > start:
            ranges.append((start, slot))
        start = slot + 8
    if start < high:
        ranges.append((start, high))
    return ranges


def _image_vfp_layout(image: ModuleImage, emit_dirs: Sequence[Path]) -> int:
    """The runtime code of the image's VFP layout (sr_runtime.h vfp_layout)."""
    from .sr_vfp_layout import PACKED, native_code, require_layout

    def declared(directory: Path) -> str:
        path = directory / "emit-summary.json"
        summary = read_json(path) if path.is_file() else {}
        return require_layout((summary.get("vfp_layout") or {}).get("layout", PACKED))

    if image.emit_dir is not None:
        return native_code(declared(image.emit_dir))
    if any(declared(directory) != PACKED for directory in emit_dirs):
        raise InputError(f"SR_MODULE_IMAGE: {image.name} has no emission to attribute its VFP layout")
    return native_code(PACKED)


def _emit_directories(library: ModuleLibrary) -> tuple[Path, ...]:
    values = (library.emit_dir, *library.emit_dirs)
    if len(set(values)) != len(values):
        raise InputError("SR_MODULE_TABLES: duplicate emission directory")
    return values


def render_library_tables(
    library: ModuleLibrary,
    *,
    build_id: str,
    expected_libraries: Sequence[str],
    text_begin: str,
    text_end: str,
    symbol: str = "sr_library_tables",
    translated: Path | None = None,
    payload_dir: Path | None = None,
) -> tuple[str, dict[str, Any]]:
    """Return (assembly, summary) for one library's runtime table set.

    Sparse (``guest_code`` other than ``embed``) images write their run payload into
    ``payload_dir`` for the assembler to include.
    """

    if library.name not in expected_libraries:
        raise InputError("SR_MODULE_TABLES: library is not in the expected set")
    expected = sorted(set(expected_libraries))
    if len(expected) != len(expected_libraries):
        raise InputError("SR_MODULE_TABLES: expected library set contains duplicates")
    dependencies = sorted(set(library.dependencies))
    if len(dependencies) != len(library.dependencies):
        raise InputError("SR_MODULE_TABLES: dependencies contain duplicates")
    emit_dirs = _emit_directories(library)
    images = [(image, _image_facts(image)) for image in library.images]
    sparse: dict[int, tuple[list[tuple[int, int]], Path]] = {}
    for index, (image, facts) in enumerate(images):
        facts["guest_code"] = image.guest_code
        if image.guest_code == "embed":
            continue
        from .sr_image_sparse import GUEST_CODE_POLICIES, image_without_loader_tables, sparse_image
        if image.guest_code not in GUEST_CODE_POLICIES or payload_dir is None or (
                image.guest_code == "omit" and image.emit_dir is None):
            raise InputError(f"SR_MODULE_IMAGE: {image.name} sparse image needs its emission")
        data = image.srimg.read_bytes()
        runs, payload, stats = (
            image_without_loader_tables(data, image.source) if image.guest_code == "omit_loader"
            else sparse_image(data, image.source, image.emit_dir, image.guest_base))
        path = payload_dir / f"image-{index}.bin"
        path.write_bytes(payload)
        facts.update(byte_count=len(payload), sparse=stats)
        sparse[index] = (runs, path)
    boundary_size = 0
    if library.boundary is not None:
        boundary_size = library.boundary.path.stat().st_size
        if boundary_size <= 0:
            raise InputError("SR_MODULE_BOUNDARY: byte range is empty")
    ranges = sorted(
        [(image.guest_base, image.guest_base + _granule(facts["span"]))
         for image, facts in images] +
        (_boundary_ranges(library.boundary, boundary_size,
                          frozenset(item.guest for item in library.trampolines))
         if library.boundary is not None else []) +
        [(item.guest, item.guest + item.size) for item in library.trampolines] +
        list(library.extra_ranges)
    )
    if any(low < 0 or high > 0x1_0000_0000 or low >= high for low, high in ranges):
        raise InputError("SR_MODULE_TABLES: malformed guest range")
    for (low_a, high_a), (low_b, _) in zip(ranges, ranges[1:]):
        if low_b < high_a:
            raise InputError("SR_MODULE_TABLES: guest ranges overlap")
    dispatch = _add_trampolines(_dispatch_rows(emit_dirs), library.trampolines)
    entries = {row[0] for row in dispatch}
    for image, _ in images:
        require_complete(image.source, {guest - image.guest_base for guest in entries},
                         code="SR_MODULE_DISPATCH_GAP", accepted=image.accepted_untranslated)
        if image.emit_dir is not None:
            emission = read_json(image.emit_dir / "emit-summary.json")
            require_translated_code(
                # Emissions from before instructions counted list only jumps.
                image.name, emission.get("untranslated_code", emission.get("untranslated_jumps", ())),
                code="SR_MODULE_DISPATCH_GAP", accepted=image.accepted_untranslated)
    table = [
        item
        for emit_dir in emit_dirs
        for item in read_json(emit_dir / "function-table.json")["functions"]
    ]
    symbol_offsets = None
    if translated is not None:
        # Multiple guest images can have a different host order than their names.
        # Runtime range maps must follow the actual partial link's placement.
        with translated.open("rb") as handle:
            elf = ELFFile(handle)
            symbols = elf.get_section_by_name(".symtab")
            if symbols is None:
                raise InputError("SR_MODULE_TABLES: translated object lacks symbols")
            symbol_offsets = {}
            for entry in symbols.iter_symbols():
                if entry["st_info"]["type"] == "STT_FUNC" and isinstance(entry["st_shndx"], int):
                    if elf.get_section(entry["st_shndx"]).name != ".text":
                        continue
                    if entry.name in symbol_offsets and symbol_offsets[entry.name] != int(entry["st_value"]):
                        raise InputError("SR_MODULE_TABLES: ambiguous translated function")
                    symbol_offsets[entry.name] = int(entry["st_value"])
        if any(item["symbol"] not in symbol_offsets for item in table):
            raise InputError("SR_MODULE_TABLES: mapped function absent from translated object")

    def host_order(item):
        if symbol_offsets is None:
            return (str(item["symbol"]), int(item["host_start"]))
        return (symbol_offsets[item["symbol"]] + int(item["host_start"]), str(item["symbol"]))

    functions = sorted(table, key=host_order)
    anchor = f"{symbol}_anchor"
    prefix = symbol
    lines = [
        ".arch armv8-a",
        '.section .data.rel.ro.sr_tables,"aw",%progbits',
        ".p2align 3",
    ]
    # These entries remain dynamic exports for G2G calls and hooks, but their
    # owner-local addresses are immutable.  STV_PROTECTED is what permits lld
    # to resolve the signed PREL32 table offsets without making the entries
    # preemptible or introducing text/data relocations.
    protected = sorted({
        str(item["symbol"]) for item in functions
        if str(item["symbol"]).startswith("sr_f_")
    } | {
        host.split()[0] for _, _, kind, host in dispatch
        if kind in {SR_DISPATCH_FUNCTION, SR_DISPATCH_LANDING}
        and host.split()[0].startswith("sr_f_")
    })
    lines += [f".protected {name}" for name in protected]
    lines.append(f"{anchor}:")
    lines.append(f"{prefix}_dispatch:")
    for guest, isa, kind, host in dispatch:
        lines.append(f".word 0x{guest:08x}")
        lines.append(f".hword {isa}, {kind}")
        lines.append(f".word {host} - {anchor}")
    lines.append(".p2align 3")
    lines.append(f"{prefix}_functions:")
    for item in functions:
        lines.append(f".word {item['symbol']} + {int(item['host_start'])} - {anchor}")
        lines.append(f".word {int(item['host_end']) - int(item['host_start'])}")
        lines.append(f".word 0x{int(item['guest_entry']):08x}, 0")
    host_map_count = 0
    host_map_format = 0
    host_map_bytes = 0
    precise_regions = any(
        (directory / 'emit-summary.json').is_file()
        and (read_json(directory / 'emit-summary.json').get('engine_lowering') or {}).get('version') == 'region-v2'
        for directory in emit_dirs)
    if library.host_map or precise_regions:
        lines.append(".p2align 3")
        lines.append(f"{prefix}_host_map:")
        records = []
        for emit_dir in emit_dirs:
            with gzip.open(emit_dir / "sr-map.jsonl.gz", "rt", encoding="utf-8") as handle:
                records.extend(json.loads(line) for line in handle)
        records.sort(key=host_order)
        from .sr_engine_observation import observation_records
        records = [part for row in records for part in observation_records(row)]
        records.sort(key=host_order)
        from .sr_pc_map import render_compact_map, FORMAT
        compact, host_map_bytes = render_compact_map(records, anchor)
        lines.extend(compact)
        host_map_format = FORMAT
        host_map_count = len(records)
    lines.append(".p2align 3")
    lines.append(f"{prefix}_ranges:")
    for low, high in ranges:
        lines.append(f".word 0x{low:08x}, 0x{high:08x}")
    lines.append(f"{prefix}_images:")
    for index, (image, facts) in enumerate(images):
        lines += [
            f".xword {prefix}_image_name_{index}",
            f".xword {prefix}_image_bytes_{index}",
            f".word {facts['byte_count']}, 0x{image.guest_base:08x}, {facts['span']}",
            f".word 0x{facts['init_function']:08x}, 0x{facts['init_array']:08x}, "
            f"{facts['init_array_count']}",
            f".word 0x{facts['exidx']:08x}, {facts['exidx_count']}, 0, 0",
            (f".xword {prefix}_image_runs_{index}" if index in sparse else ".xword 0"),
            f".word {len(sparse[index][0]) if index in sparse else 0}, "
            f"{_image_vfp_layout(image, emit_dirs)}",
        ]
    lines.append(f"{prefix}_libraries:")
    lines += [f".xword {prefix}_library_name_{index}" for index in range(len(expected))]
    lines.append(f"{prefix}_dependencies:")
    lines += [f".xword {prefix}_dependency_name_{index}" for index in range(len(dependencies))]
    lines += [
        ".p2align 3",
        f".global {symbol}",
        f".type {symbol}, %object",
        f"{symbol}:",
        f".word {SR_RUNTIME_ABI_VERSION}, 0",
        f".xword {prefix}_library_name_{expected.index(library.name)}",
        f".xword {prefix}_build_id",
        f".word {len(expected)}, 0",
        f".xword {prefix}_libraries",
        f".word {len(dependencies)}, 0",
        f".xword {prefix}_dependencies" if dependencies else ".xword 0",
        f".word {len(ranges)}, 0",
        f".xword {prefix}_ranges",
        f".word {len(images)}, 0",
        f".xword {prefix}_images",
        (f".xword {prefix}_boundary_bytes" if library.boundary is not None
         else ".xword 0"),
        (f".word 0x{library.boundary.guest_base:08x}, {boundary_size}"
         if library.boundary is not None else ".word 0, 0"),
        f".word {len(dispatch)}, 0",
        f".xword {prefix}_dispatch",
        f".xword {prefix}_host_map" if host_map_count else ".xword 0",
        f".word {host_map_count}, {host_map_format}",
        f".xword {prefix}_functions",
        f".word {len(functions)}",
        f".word {text_begin} - {anchor}",
        # The text size is a link-time constant (end - begin, both defined
        # elsewhere); the link defines it as an absolute symbol.
        f".word {text_end}_size, 0",
        f".xword {anchor}",
        f".xword {prefix}_contract_id",
        f".size {symbol}, .-{symbol}",
        '.section .rodata.sr_tables,"a",%progbits',
        f"{prefix}_build_id: .asciz \"{build_id}\"",
        f"{prefix}_contract_id: .asciz \"sr-c5-module-tables-v1\"",
    ]
    lines += [f"{prefix}_library_name_{index}: .asciz \"{name}\""
              for index, name in enumerate(expected)]
    lines += [f"{prefix}_dependency_name_{index}: .asciz \"{name}\""
              for index, name in enumerate(dependencies)]
    for index, (image, facts) in enumerate(images):
        lines += [f"{prefix}_image_name_{index}: .asciz \"{image.name}\"", ".p2align 4",
                  f"{prefix}_image_bytes_{index}:"]
        if index in sparse:
            runs, path = sparse[index]
            lines.append(f'.incbin "{path.resolve()}"')
            lines += [".p2align 2", f"{prefix}_image_runs_{index}:"]
            lines += [f".word 0x{offset:x}, {size}" for offset, size in runs]
        else:
            lines.append(f'.incbin "{image.srimg.resolve()}", 0, {facts["byte_count"]}')
    if library.boundary is not None:
        lines += [
            ".p2align 4",
            f"{prefix}_boundary_bytes:",
            f'.incbin "{library.boundary.path.resolve()}"',
        ]
    lines.append('.section .note.GNU-stack,"",%progbits')
    summary = {
        "library": library.name,
        "build_id": build_id,
        "dispatch": len(dispatch),
        "dispatch_functions": sum(row[2] == SR_DISPATCH_FUNCTION for row in dispatch),
        "dispatch_trampolines": sum(row[2] == SR_DISPATCH_TRAMPOLINE for row in dispatch),
        "dispatch_landing_pads": sum(row[2] == SR_DISPATCH_LANDING for row in dispatch),
        "function_map": len(functions),
        "host_map": host_map_count,
        "host_map_format": host_map_format,
        "host_map_bytes": host_map_bytes,
        "images": [{"name": image.name, **facts} for image, facts in images],
        "boundary_bytes": boundary_size,
        "guest_ranges": [[low, high] for low, high in ranges],
    }
    summary["artifact_identity"] = stable_digest(summary)
    return "\n".join(lines) + "\n", summary


def _require_tool(*names: str) -> str:
    selected = next((shutil.which(name) for name in names if shutil.which(name)), None)
    if selected is None:
        raise ToolchainError(f"SR_MODULE_TOOL_MISSING: {' or '.join(names)}")
    return selected


def _run(command: Sequence[str], *, reason: str) -> None:
    completed = subprocess.run(command, check=False, capture_output=True, text=True)
    if completed.returncode:
        lines = [line.strip() for line in completed.stderr.splitlines() if line.strip()]
        detail = next((line for line in lines if "error:" in line or "undefined reference" in line),
                      lines[0] if lines else "command failed without diagnostics")
        raise ToolchainError(f"{reason}: {detail}")


def _validate_emit_dir(emit_dir: Path, layout_profile: Path | Mapping | None = None) -> list[Path]:
    summary = read_json(emit_dir / "emit-summary.json")
    objects = sorted((emit_dir / "functions").glob("sr_f_*.o"))
    if summary.get("decision") != "PASS" or summary.get("assembly", {}).get("failures") != 0:
        raise InputError(f"SR_MODULE_EMIT: emission did not pass: {emit_dir.name}")
    if int(summary.get("functions", -1)) != len(objects) or not objects:
        raise InputError(f"SR_MODULE_EMIT: object count differs: {emit_dir.name}")
    for name in ("entries.jsonl", "function-table.json", "sr-map.jsonl.gz"):
        if not (emit_dir / name).is_file():
            raise InputError(f"SR_MODULE_EMIT: {emit_dir.name} misses {name}")
    if layout_profile is not None:
        from .sr_function_layout import order_function_objects
        profile = layout_profile if isinstance(layout_profile, Mapping) else read_json(layout_profile)
        objects = order_function_objects(objects, profile,
                                         source_digest=summary.get('source_digest', ''))
    return objects


def translated_emission_identity(emit_dir: Path, objects: Sequence[Path]) -> str:
    """Bind the exact input objects and summary at the image emission boundary."""
    from .sr_work_cache import work_environment_identity

    inputs = {f'functions/{path.name}': path for path in objects}
    inputs['emit-summary.json'] = emit_dir / 'emit-summary.json'
    return work_environment_identity(inputs)


def _assemble(compiler: str, source: Path, output: Path, include: Path) -> None:
    _run(
        [
            compiler, "-D_GNU_SOURCE", "-march=armv8-a", "-fPIC",
            "-fvisibility=hidden", "-Wall", "-Wextra", "-Werror",
            "-I", str(include), "-c", str(source), "-o", str(output),
        ],
        reason="SR_MODULE_ASSEMBLY_FAILED",
    )


def _partial_link(linker: str, objects: Sequence[Path], output: Path) -> None:
    # A whole game (DMTest: 53k functions) exceeds the argument limit; ld reads
    # the object list from a response file next to the output.
    listing = output.with_name(output.name + ".objects")
    listing.write_text("".join(f'"{path}"\n' for path in map(str, objects)), encoding="utf-8")
    _run(
        [linker, "-r", "-o", str(output), f"@{listing}"],
        reason="SR_MODULE_PARTIAL_LINK_FAILED",
    )


def _undefined_thunks(objects: Sequence[Path], nm: str) -> set[str]:
    names: set[str] = set()
    for start in range(0, len(objects), 400):
        completed = subprocess.run(
            [nm, "-u", *map(str, objects[start:start + 400])],
            check=False,
            capture_output=True,
            text=True,
        )
        if completed.returncode:
            raise ToolchainError("SR_MODULE_NM_FAILED: translated object scan failed")
        for line in completed.stdout.splitlines():
            fields = line.split()
            if fields and fields[-1].startswith("sr_thunk_"):
                names.add(fields[-1])
    return names


def _elf_exports(path: Path) -> dict[str, int]:
    with path.open("rb") as handle:
        elf = ELFFile(handle)
        symbols = elf.get_section_by_name(".dynsym")
        if symbols is None:
            raise InputError(f"SR_MODULE_SOURCE: {path.name} has no dynamic symbols")
        return {
            symbol.name: int(symbol["st_value"])
            for symbol in symbols.iter_symbols()
            if symbol.name and symbol["st_shndx"] != "SHN_UNDEF"
        }


def _internal_import_targets(prelink_dir: Path, image: str) -> dict[str, set[int]]:
    result: dict[str, set[int]] = {}
    path = prelink_dir / f"{image}.relocations.jsonl.gz"
    with gzip.open(path, "rt", encoding="utf-8") as handle:
        for line in handle:
            record = json.loads(line)
            if record.get("class") == "INTERNAL" and record.get("type") == "R_ARM_JUMP_SLOT":
                result.setdefault(str(record["symbol"]), set()).add(int(record["result"]))
    return result


def _reachable(library: str, dependencies: Mapping[str, Sequence[str]]) -> set[str]:
    """``library`` and everything it depends on, directly or not."""
    found, pending = {library}, [library]
    while pending:
        for name in dependencies.get(pending.pop(), ()):
            if name not in found:
                found.add(name)
                pending.append(name)
    return found


def _address_taken_import_slots(
    prelink_dir: Path, image_owners: Mapping[str, str],
    bindings: Sequence[Mapping[str, Any]], trampolines: Sequence[Mapping[str, Any]],
    dependencies: Mapping[str, Sequence[str]],
) -> dict[str, tuple[ModuleTrampoline, ...]]:
    """Dispatch rows for import addresses a guest image stores as data.

    SR-C2 writes an import's single boundary slot (one per symbol, like the one
    libc address on ARM32) into GLOB_DAT/ABS32 words.  A later call through such
    a word (libcurl's Curl_ccalloc = calloc, its default fwrite_func) dispatches
    at run time, so the slot routes to the importer's own thunk, where its PLT
    call goes.  JUMP_SLOT words are only read by PLT calls, bound statically.
    When several libraries store the address, the one all the others depend on
    serves it: it is loaded whenever any of them runs.
    """
    slots = {str(item["symbol"]): int(item["guest_address"])
             for item in bindings if item.get("class") == "IMPORT"}
    thunks = {(str(item["image"]), str(item["symbol"])): str(item["thunk_symbol"])
              for item in trampolines}
    owners: dict[int, dict[str, str]] = {}
    for image, library in sorted(image_owners.items()):
        path = prelink_dir / f"{image}.relocations.jsonl.gz"
        with gzip.open(path, "rt", encoding="utf-8") as handle:
            for line in handle:
                record = json.loads(line)
                if (record.get("class") != "IMPORT"
                        or record.get("type") not in {"R_ARM_GLOB_DAT", "R_ARM_ABS32"}):
                    continue
                symbol = str(record.get("symbol", ""))
                if symbol not in slots or record.get("result") != slots[symbol]:
                    raise InputError(f"SR_MODULE_IMPORT_ADDRESS: {image}:{symbol} is not its slot")
                thunk = thunks.get((library, symbol))
                if thunk is None:
                    raise InputError(f"SR_MODULE_IMPORT_ADDRESS: {library} has no {symbol} thunk")
                owners.setdefault(slots[symbol], {})[library] = thunk
    names = {address: symbol for symbol, address in slots.items()}
    result: dict[str, list[ModuleTrampoline]] = {}
    for guest, thunks in sorted(owners.items()):
        library = next((name for name in sorted(thunks)
                        if all(name in _reachable(other, dependencies) for other in thunks)), None)
        if library is None or len(set(thunks.values())) != 1:
            raise InputError(f"SR_MODULE_IMPORT_ADDRESS: {names[guest]} escapes from two libraries")
        result.setdefault(library, []).append(ModuleTrampoline(guest, thunks[library]))
    return {name: tuple(values) for name, values in result.items()}


def _translated_entries(emit_dirs: Sequence[Path]) -> set[str]:
    return {
        str(record["symbol"])
        for emit_dir in emit_dirs
        for record in read_jsonl(emit_dir / "entries.jsonl")
        if str(record["symbol"]).startswith("sr_f_")
    }


def _is_weak_absent_binding(binding: Mapping[str, Any] | None, *, label: str) -> bool:
    if binding is None or binding.get("class") != "WEAK_ABSENT":
        return False
    if int(binding.get("guest_address", -1)) != 0:
        raise InputError(f"SR_MODULE_WEAK: {label} is not null-bound")
    return True


def _g2g_requires_dispatch(importer: str, target: str, product: Mapping[str, Any]) -> bool:
    owners = {item["name"]: item["owner"] for item in product["images"]}
    dependencies = {item["name"]: item["dependencies"] for item in product["libraries"]}
    target_owner = owners.get(target)
    if target_owner is None or importer not in dependencies:
        raise InputError(f"SR_MODULE_G2G: unsupported product edge {importer} -> {target}")
    return target_owner not in _reachable(importer, dependencies)


def _resolve_direct_import_thunks(
    *,
    image: str,
    required: set[str],
    entries: set[str],
    all_entries: set[str],
    exports: Mapping[str, Mapping[str, int]],
    internal: Mapping[str, set[int]],
    plan: Mapping[str, Any],
    ledger: Mapping[str, Any],
    image_bases: Mapping[str, int],
    product: Mapping[str, Any],
) -> tuple[dict[str, tuple[str, str | None, int | None]], dict[str, int], list[str]]:
    provided = {
        str(item["thunk_symbol"])
        for item in plan["trampolines"]
        if item["image"] == image
    }
    missing = sorted(required - provided)
    bindings = {str(item["symbol"]): item for item in ledger["bindings"]}
    resolved: dict[str, tuple[str, str | None, int | None]] = {}
    reasons = {"g2g": 0, "g2g_dispatch": 0, "internal": 0, "weak_absent": 0}
    failures: list[str] = []
    for thunk in missing:
        symbol = thunk[len("sr_thunk_"):]
        binding = bindings.get(symbol)
        target: str | None = None
        dispatch_target: int | None = None
        reason: str | None = None
        if binding is not None and binding.get("class") == "G2G":
            target_image = str(binding["target_image"])
            target_symbol = str(binding["target_symbol"])
            value = exports.get(target_image, {}).get(target_symbol)
            base = image_bases.get(target_image)
            if value is not None and base is not None:
                target = f"sr_f_{(base + (value & ~1)) & 0xffff_ffff:08x}"
                if _g2g_requires_dispatch(image, target_image, product):
                    dispatch_target = (base + value) & 0xffff_ffff
                    reason = "g2g_dispatch"
                else:
                    reason = "g2g"
        elif _is_weak_absent_binding(binding, label=f"{image}:{symbol}"):
            reason = "weak_absent"
        elif symbol in internal:
            targets = internal[symbol]
            if len(targets) != 1:
                failures.append(f"SR_MODULE_INTERNAL: {image}:{symbol} has several targets")
                continue
            target = f"sr_f_{next(iter(targets)) & ~1:08x}"
            reason = "internal"
        if reason is None or (reason != "weak_absent" and
                              (target is None or target not in all_entries)):
            failures.append(f"SR_MODULE_THUNK: unresolved translated import {image}:{symbol}")
            continue
        if reason == "internal" and target not in entries:
            failures.append(f"SR_MODULE_INTERNAL: {image}:{symbol} is not owner-local")
            continue
        resolved[thunk] = (reason, target, dispatch_target)
        reasons[reason] += 1
    return resolved, reasons, failures


def _render_direct_import_thunks(
    *, image: str, objects: Sequence[Path], entries: set[str], all_entries: set[str],
    exports: Mapping[str, Mapping[str, int]], internal: Mapping[str, set[int]],
    plan: Mapping[str, Any], ledger: Mapping[str, Any], image_bases: Mapping[str, int],
    nm: str, product: Mapping[str, Any],
) -> tuple[str, dict[str, int]]:
    resolved, reasons, failures = _resolve_direct_import_thunks(
        image=image, required=_undefined_thunks(objects, nm), entries=entries,
        all_entries=all_entries, exports=exports, internal=internal, plan=plan,
        ledger=ledger, image_bases=image_bases, product=product,
    )
    if failures:
        raise InputError("; ".join(failures[:12]) + f"; unresolved={len(failures)}")
    lines = ['#include "sr_runtime.h"', ".arch armv8-a", ".text", ".p2align 2"]
    for thunk, (reason, target, dispatch_target) in sorted(resolved.items()):
        if not _SAFE_SYMBOL.fullmatch(thunk) or (
            target is not None and not _SAFE_SYMBOL.fullmatch(target)
        ):
            raise InputError("SR_MODULE_THUNK: invalid assembler symbol")
        lines += [
            f".global {thunk}", f".hidden {thunk}", f".type {thunk}, %function",
            f"{thunk}:",
        ]
        if reason == "weak_absent":
            lines += ["    brk #SR_TRAP_IMPORT_UNIMPLEMENTED", "    ret"]
        elif reason == "g2g_dispatch":
            assert dispatch_target is not None
            lines += [
                f"    movz w16, #{dispatch_target & 0xffff}",
                f"    movk w16, #{dispatch_target >> 16}, lsl #16",
                "    b sr_dispatch_call",
            ]
        else:
            lines.append(f"    b {target}")
        lines.append(f".size {thunk}, .-{thunk}")
    lines.append('.section .note.GNU-stack,"",%progbits')
    return "\n".join(lines) + "\n", reasons


def audit_product_link_inputs(
    inputs: ProductModuleInputs,
    *, progress_callback: Callable[[Mapping[str, Any]], object] | None = None,
) -> dict[str, Any]:
    """Check every translated import before instruction qualification begins.

    This uses the link kit's resolver and current emitted entries. It neither
    links a product nor promotes any translation evidence.
    """
    started = time.monotonic()
    validate_product_profile(inputs.product)
    product = inputs.product
    if set(inputs.images) != {item['name'] for item in product['images']}:
        raise InputError('SR_MODULE_CONFIG: image set differs from profile')
    _module_progress(progress_callback, started=started, phase='validate-link-inputs', progress=0)
    objects = {name: _validate_emit_dir(item['emit_dir']) for name, item in inputs.images.items()}
    plan = load_thunk_plan(inputs.thunk_kit / 'thunk-plan.json')
    ledger = read_json(inputs.boundary_ledger)
    libraries = sorted(item['name'] for item in product['libraries'])
    if (tuple(sorted(plan['libraries'])) != tuple(libraries)
            or plan.get('boundary_ledger_id') != ledger.get('boundary_ledger_id')):
        raise InputError('SR_MODULE_D2: thunk plan, product or boundary ledger differs')
    entries = {name: _translated_entries([item['emit_dir']]) for name, item in inputs.images.items()}
    all_entries = set().union(*entries.values())
    exports = {name: _elf_exports(item['source']) for name, item in inputs.images.items()}
    bases = {item['name']: item['guest_base'] for item in product['images']}
    internal = {name: _internal_import_targets(inputs.prelink_dir, name) for name in inputs.images}
    nm = _require_tool('aarch64-linux-gnu-nm', 'nm')
    counts, failures = {}, []
    for index, library in enumerate(libraries):
        owned = [item['name'] for item in product['images'] if item['owner'] == library]
        targets: dict[str, set[int]] = {}
        for name in owned:
            for symbol, values in internal[name].items():
                targets.setdefault(symbol, set()).update(values)
        required = _undefined_thunks([obj for name in owned for obj in objects[name]], nm)
        _, reasons, rejected = _resolve_direct_import_thunks(
            image=library, required=required, entries=set().union(*(entries[name] for name in owned)),
            all_entries=all_entries, exports=exports, internal=targets, plan=plan,
            ledger=ledger, image_bases=bases, product=product,
        )
        failures.extend(rejected)
        counts[library] = dict(required=len(required), direct=sum(reasons.values()),
                               unresolved=len(rejected), reasons=reasons)
        _module_progress(progress_callback, started=started, phase='resolve-link-inputs',
                         progress=100*(index+1)/len(libraries), completed=index+1, total=len(libraries))
    return dict(decision='FAIL' if failures else 'PASS', libraries=counts,
                unresolved=len(failures), failures=failures, exact_pc_promotion='UNMEASURED')


def _marker(symbol: str) -> str:
    if not _SAFE_SYMBOL.fullmatch(symbol):
        raise InputError("SR_MODULE_MARKER: invalid assembler symbol")
    return (
        ".arch armv8-a\n.text\n.p2align 4\n"
        f".global {symbol}\n.hidden {symbol}\n{symbol}:\n"
        '.section .note.GNU-stack,"",%progbits\n'
    )


def _copy_file(source: Path, destination: Path) -> None:
    destination.parent.mkdir(parents=True, exist_ok=True)
    shutil.copy2(source, destination)




def build_product_link_kit(
    inputs: ProductModuleInputs,
    output: Path,
    *,
    progress_callback: Callable[[Mapping[str, Any]], object] | None = None,
) -> dict[str, Any]:
    """Assemble the self-contained SR-C5 link kit from accepted B1/C2/D2 inputs."""

    started = time.monotonic()
    validate_product_profile(inputs.product)
    if set(inputs.images) != {v["name"] for v in inputs.product["images"]}:
        raise InputError("SR_MODULE_CONFIG: image set differs from profile")
    _module_progress(progress_callback, started=started, phase="validate", progress=0.0)
    if platform.machine() != "aarch64":
        raise ToolchainError("SR_MODULE_HOST: translated objects must be assembled on AArch64")
    output = output.resolve()
    if output.exists() and (not output.is_dir() or any(output.iterdir())):
        raise InputError(f"SR_MODULE_OUTPUT: output namespace is not empty: {output}")
    output.mkdir(parents=True, exist_ok=True)
    compiler = _require_tool("gcc", "aarch64-linux-gnu-gcc")
    linker = _require_tool("aarch64-linux-gnu-ld", "ld")
    nm = _require_tool("aarch64-linux-gnu-nm", "nm")
    root = Path(__file__).resolve().parents[2]
    runtime = root / "native" / "sr_runtime"

    product = inputs.product
    library_records = {v["name"]: v for v in product["libraries"]}
    product_libraries = tuple(sorted(library_records))
    owned_image_names = {
        name: tuple(v["name"] for v in product["images"] if v["owner"] == name)
        for name in product_libraries
    }
    if not set(inputs.function_layout_profiles) <= set(inputs.images):
        raise InputError('SR_MODULE_CONFIG: layout profile image is unknown')
    layout_profiles = {name: read_json(path) for name, path in inputs.function_layout_profiles.items()}
    objects_by_emit = {name: _validate_emit_dir(v["emit_dir"], layout_profiles.get(name))
                       for name, v in inputs.images.items()}
    from .sr_guest_optimizations import fp_status_product
    fp_status_product({name: read_json(v["emit_dir"] / "emit-summary.json")
                       for name, v in inputs.images.items()})
    plan = load_thunk_plan(inputs.thunk_kit / "thunk-plan.json")
    if tuple(sorted(plan["libraries"])) != product_libraries:
        raise InputError("SR_MODULE_D2: thunk-plan library set differs")
    ledger = read_json(inputs.boundary_ledger)
    if plan.get("boundary_ledger_id") != ledger.get("boundary_ledger_id"):
        raise InputError("SR_MODULE_D2: thunk plan and boundary ledger differ")

    image_bases = {v["name"]: v["guest_base"] for v in product["images"]}
    guest_code = {v["name"]: image_guest_code(product, v) for v in product["images"]}
    sources = {name: v["source"] for name, v in inputs.images.items()}
    image_specs = {
        name: ModuleImage(name, v["srimg"], v["source"], image_bases[name],
                          v["emit_dir"], guest_code[name],
                          tuple(inputs.accepted_untranslated.get(name, ())))
        for name, v in inputs.images.items()
    }
    boundary_path = inputs.prelink_dir / "sr-boundary-objects.bin"
    if not boundary_path.is_file():
        raise InputError("SR_MODULE_C2: boundary byte artifact is missing")
    _module_progress(progress_callback, started=started, phase="inputs", progress=10.0)

    trampolines: dict[str, tuple[ModuleTrampoline, ...]] = {}
    for library in product_libraries:
        trampolines[library] = tuple(
            ModuleTrampoline(
                int(item["guest_address"]), str(item["thunk_symbol"]), int(item["size"])
            )
            for item in plan["trampolines"] if item["image"] == library
        )
    lent = _address_taken_import_slots(
        inputs.prelink_dir, {v["name"]: v["owner"] for v in product["images"]},
        ledger["bindings"], plan["trampolines"],
        {v["name"]: v["dependencies"] for v in product["libraries"]},
    )
    for library, slots in lent.items():
        trampolines[library] += slots
    backing_ranges = tuple(
        (int(item["backing_guest_address"]),
         int(item["backing_guest_address"]) + int(item["backing_size"]))
        for item in plan["data_objects"] if "backing_guest_address" in item
    )
    libraries = {}
    for name, owned in owned_image_names.items():
        emit_dirs = tuple(inputs.images[v]["emit_dir"] for v in owned)
        libraries[name] = ModuleLibrary(
            name, emit_dirs[0], tuple(image_specs[v] for v in owned),
            dependencies=tuple(library_records[name]["dependencies"]),
            emit_dirs=emit_dirs[1:], trampolines=trampolines[name],
            boundary=(ModuleBoundary(boundary_path, product["boundary_base"],
                                     tuple(t.guest for v in lent.values() for t in v))
                      if name == product["boundary_owner"] else None),
            extra_ranges=backing_ranges if name == product["boundary_owner"] else (),
        )

    kit = output / "link-kit"
    kit.mkdir()
    summaries: dict[str, Any] = {}
    direct_counts: dict[str, dict[str, int]] = {}
    owned_emit_dirs = {
        name: tuple(inputs.images[v]["emit_dir"] for v in owned)
        for name, owned in owned_image_names.items()
    }
    owned_objects = {
        name: [
            item
            for emit_name in emit_names
            for item in objects_by_emit[emit_name]
        ]
        for name, emit_names in owned_image_names.items()
    }
    emission_identities = {
        name: translated_emission_identity(inputs.images[name]["emit_dir"], objects)
        for name, objects in sorted(objects_by_emit.items())
    }
    object_counts = {name: len(values) for name, values in owned_objects.items()}
    directories = {
        name: kit / "libraries" / safe_library_name(name)
        for name in product_libraries
    }
    for directory in directories.values():
        directory.mkdir(parents=True)

    # Owner-local links are independent; consume results in stable order.
    with ThreadPoolExecutor(max_workers=len(product_libraries)) as pool:
        links = {
            name: pool.submit(
                _partial_link,
                linker,
                owned_objects[name],
                directories[name] / "translated.o",
            )
            for name in product_libraries
        }
        for name in product_libraries:
            links[name].result()
    _module_progress(
        progress_callback, started=started, phase="partial-link", progress=30.0,
        completed=len(product_libraries), total=len(product_libraries),
    )

    entry_indexes = {
        name: _translated_entries(emit_dirs)
        for name, emit_dirs in owned_emit_dirs.items()
    }
    all_entries = set().union(*entry_indexes.values())
    exports = {
        name: _elf_exports(path)
        for name, path in sources.items()
        if name in image_bases
    }
    image_internal_targets = {
        name: _internal_import_targets(inputs.prelink_dir, name) for name in inputs.images
    }
    internal_targets: dict[str, dict[str, set[int]]] = {}
    for name, owned in owned_image_names.items():
        values: dict[str, set[int]] = {}
        for image in owned:
            for symbol, targets in image_internal_targets[image].items():
                values.setdefault(symbol, set()).update(targets)
        internal_targets[name] = values
    for index, library_name in enumerate(product_libraries):
        safe = safe_library_name(library_name)
        directory = directories[library_name]

        tag = library_records[library_name]["tag"]
        begin, end = f"sr_{tag}_text_begin", f"sr_{tag}_text_end"
        (directory / "text-begin.S").write_text(_marker(begin), encoding="utf-8")
        (directory / "text-end.S").write_text(_marker(end), encoding="utf-8")
        direct_source, direct_counts[library_name] = _render_direct_import_thunks(
            image=library_name,
            objects=owned_objects[library_name],
            entries=entry_indexes[library_name],
            all_entries=all_entries,
            exports=exports,
            internal=internal_targets[library_name],
            plan=plan,
            ledger=ledger,
            image_bases=image_bases,
            nm=nm,
            product=product,
        )
        (directory / "direct-imports.S").write_text(direct_source, encoding="utf-8")
        tables, summaries[library_name] = render_library_tables(
            libraries[library_name],
            build_id=inputs.build_id,
            expected_libraries=product_libraries,
            text_begin=begin,
            text_end=end,
            translated=directory / "translated.o",
            payload_dir=directory,
        )
        (directory / "tables.S").write_text(tables, encoding="utf-8")
        for name in ("text-begin", "text-end", "direct-imports", "tables"):
            _assemble(compiler, directory / f"{name}.S", directory / f"{name}.o", runtime)
        thunk_source = inputs.thunk_kit / safe
        for name in ("sr_thunks.c", "sr_thunks.S", "sr_trampolines.c"):
            _copy_file(thunk_source / name, directory / name)
        _module_progress(
            progress_callback,
            started=started,
            phase="assemble-link-kit",
            progress=30.0 + 30.0 * (index + 1) / len(product_libraries),
            completed=index + 1,
            total=len(product_libraries),
        )

    shared = kit / "shared"
    for name in ("sr_thunk_support.c", "sr_boundary_data.c", "sr_reverse_templates.S"):
        _copy_file(inputs.thunk_kit / name, shared / name)
    _copy_file(inputs.thunk_kit / "thunk-plan.json", kit / "thunk-plan.json")
    include = kit / "include"
    for name in ("sr_runtime.h", "sr_runtime_internal.h", "sr_fp_status.h", "sr_fp_status_asm.h", "sr_pc_map.h",
                 "sr_vfp_layout.h"):
        _copy_file(runtime / name, include / name)
    runtime_kit = kit / "runtime"
    for name in (
        "sr_log.c", "sr_live.c", "sr_window.c", "sr_heap.c", "sr_thread.c", "sr_dispatch.c",
        "sr_ehabi.c", "sr_trap.c", "sr_init.c", "sr_runtime_layout.c", "sr_variants.c", "sr_entry.S",
        "sr_stubs.S", "sr_library_ctor.c", "sr_lookup_forwarders.S", "sr_runtime.h",
        "sr_runtime_internal.h", "sr_fp_status.h", "sr_fp_status_asm.h", "sr_tls29.h", "sr_pc_map.h",
        "sr_variants.h", "sr_vfp_layout.h",
    ):
        _copy_file(runtime / name, runtime_kit / name)
    native_module = root / "native" / "sr_module"
    _copy_file(native_module / "build-android.sh", kit / "build-android.sh")
    (kit / "product-build.conf").write_text(render_android_product_config(product), encoding="utf-8")
    for name in product_libraries:
        (kit / "libraries" / safe_library_name(name) / "exports.map").write_text(
            render_product_version_script(product, name), encoding="utf-8")
    os.chmod(kit / "build-android.sh", 0o755)
    _module_progress(progress_callback, started=started, phase="package", progress=70.0)

    manifest: dict[str, Any] = {
        "schema": "armport_sr_c5_link_kit_v1",
        "build_id": inputs.build_id,
        "target": "aarch64",
        "libraries": list(product_libraries),
        "product": dict(product),
        "translated_objects": object_counts,
        "translated_emission_identities": emission_identities,
        "translated_text_only": True,
        "tables": summaries,
        "direct_imports": direct_counts,
        "trampoline_slots": {
            name: len(trampolines[name]) for name in product_libraries
        },
        "boundary_bytes": boundary_path.stat().st_size,
        "thunk_mode": "stub" if plan.get("stub_mode") else "full",
    }
    if inputs.function_layout_profiles:
        profile_dir = kit / 'layout-profiles'
        profile_dir.mkdir()
        manifest['function_layout'] = {}
        for name, profile in sorted(layout_profiles.items()):
            target = profile_dir / (safe_library_name(name)+'.json')
            write_json(target, profile)
            manifest['function_layout'][name] = {
                'profile': str(target.relative_to(kit)),
                'ordered_functions': len(objects_by_emit[name]),
            }
    manifest["artifact_identity"] = tree_identity(kit)
    write_json(kit / "manifest.json", manifest)
    _module_progress(progress_callback, started=started, phase="linux-m0", progress=75.0)
    linux = build_linux_flavor(kit, output / "linux")
    write_json(output / "assembly-summary.json", {
        "schema": "armport_sr_c5_assembly_v1",
        "decision": "PASS",
        "build_id": inputs.build_id,
        "libraries": len(product_libraries),
        "translated_functions": sum(object_counts.values()),
        "dispatch_entries": sum(item["dispatch"] for item in summaries.values()),
        "trampoline_slots": sum(len(value) for value in trampolines.values()),
        "link_kit_identity": manifest["artifact_identity"],
        "linux_link": linux["decision"],
    })
    _module_progress(
        progress_callback,
        started=started,
        phase="complete",
        progress=100.0,
        completed=len(product_libraries),
        total=len(product_libraries),
    )
    return {**manifest, "linux": linux}


def _audit_translated_text_bounds(elf: ELFFile, translated: Path, tag: str) -> None:
    """Exclude native functions, proving any linker erratum repair against input.

    Read accepted object symbols as the authority rather than guessing native
    ownership from names or interpreting bytes after an unowned BRK.
    """
    table = elf.get_section_by_name('.symtab')
    if table is None or not translated.is_file():
        raise InputError('SR_MODULE_TEXT_BOUNDS: missing linked or accepted symbols')
    symbols = list(table.iter_symbols())
    def marker(suffix: str):
        matches = [s for s in symbols
                   if s.name == f'sr_{tag}_text_{suffix}' and s['st_shndx'] != 'SHN_UNDEF']
        if len(matches) != 1:
            raise InputError('SR_MODULE_TEXT_BOUNDS: marker absent or ambiguous')
        return matches[0]
    begin, finish = marker('begin'), marker('end')
    low, high = int(begin['st_value']), int(finish['st_value'])
    if (low >= high or not isinstance(begin['st_shndx'], int)
            or begin['st_shndx'] != finish['st_shndx']):
        raise InputError('SR_MODULE_TEXT_BOUNDS: empty translated extent')
    section = elf.get_section(begin['st_shndx'])
    if (not section['sh_flags'] & 4 or low < section['sh_addr']
            or high > section['sh_addr']+section['sh_size']):
        raise InputError('SR_MODULE_TEXT_BOUNDS: invalid translated section')
    with translated.open('rb') as stream:
        source = ELFFile(stream)
        source_symbols = source.get_section_by_name('.symtab')
        if source_symbols is None:
            raise InputError('SR_MODULE_TEXT_BOUNDS: accepted object symbols absent')
        accepted = {s.name for s in source_symbols.iter_symbols()
                    if s['st_info']['type'] == 'STT_FUNC' and isinstance(s['st_shndx'], int)
                    and source.get_section(s['st_shndx'])['sh_flags'] & 4}
        source_text = source.get_section_by_name('.text')
        source_code = source_text.data() if source_text is not None else b''
        # Erratum thunks must replay one actual local literal load replaced by
        # a branch, then return to the immediately following guest instruction.
        repair_loads = {}
        for relocation_section in source.iter_sections():
            if (relocation_section['sh_type'] != 'SHT_RELA'
                    or source.get_section(relocation_section['sh_info']).name != '.text'):
                continue
            relocation_symbols = source.get_section(relocation_section['sh_link'])
            for relocation in relocation_section.iter_relocations():
                target = relocation_symbols.get_symbol(relocation['r_info_sym'])
                if (relocation['r_info_type'] == 286 and target['st_info']['type'] == 'STT_SECTION'
                        and target['st_shndx'] == source.get_section_index('.text')):
                    repair_loads[int(relocation['r_offset'])] = int(relocation['r_addend'])
    found = set()
    accepted_ranges = []
    linker_thunks = []
    for symbol in symbols:
        if symbol['st_info']['type'] != 'STT_FUNC' or not isinstance(symbol['st_shndx'], int):
            continue
        start = int(symbol['st_value']); end = start + int(symbol['st_size'])
        inside = low <= start < high
        overlaps = inside or (start < high and end > low)
        if symbol.name in accepted:
            if not inside or end > high:
                raise InputError('SR_MODULE_TEXT_BOUNDS: accepted function outside translated extent')
            found.add(symbol.name)
            accepted_ranges.append((start, end))
        elif overlaps:
            linker_thunks.append((symbol, start, end))
    if found != accepted:
        raise InputError('SR_MODULE_TEXT_BOUNDS: accepted function missing from linked image')
    if linker_thunks:
        if not accepted_ranges:
            raise InputError('SR_MODULE_TEXT_BOUNDS: native function inside translated extent')
        linked_code = section.data()
        for symbol, start, end in linker_thunks:
            # Android NDK r23 LLD can place a Cortex-A53 erratum 843419
            # branch thunk immediately after the translated input section.
            # Keep it within the byte-equality extent, but never classify it as
            # guest code: accept only LLD's local, fixed-shape 8-byte thunk at
            # the tail, branching back into an accepted function.
            if (symbol['st_info']['bind'] != 'STB_LOCAL'
                    or not re.fullmatch(r'__CortexA53843419_[0-9A-Fa-f]+', symbol.name)
                    or int(symbol['st_size']) != 8
                    or symbol['st_shndx'] != begin['st_shndx']
                    or start < low+len(source_code)
                    or end > high or start % 4):
                raise InputError('SR_MODULE_TEXT_BOUNDS: native function inside translated extent')
            offset = start - int(section['sh_addr'])
            code = linked_code[offset:offset + 8]
            if len(code) != 8:
                raise InputError('SR_MODULE_TEXT_BOUNDS: invalid Cortex-A53 linker thunk')
            load, branch = (int.from_bytes(code[i:i + 4], 'little') for i in (0, 4))
            immediate = branch & 0x03ffffff
            if immediate & 0x02000000:
                immediate -= 0x04000000
            destination = start + 4 + immediate * 4
            victim = destination-4
            source_offset = victim-low
            target = repair_loads.get(source_offset)
            victim_offset = victim-int(section['sh_addr'])
            patched = int.from_bytes(linked_code[victim_offset:victim_offset+4], 'little')
            original = int.from_bytes(source_code[source_offset:source_offset+4], 'little')
            expected_load = ((original & ~0x003ffc00) | (((low+target) & 0xfff) >> 3) << 10
                             if target is not None else -1)
            to_thunk = 0x14000000 | (((start-victim)//4) & 0x03ffffff)
            if (load & 0xffc00000 != 0xf9400000 or load & 31 != 17
                    or (load >> 5) & 31 != 16
                    or branch & 0xfc000000 != 0x14000000
                    or not any(first <= victim < destination < last for first, last in accepted_ranges)
                    or not 0 <= source_offset <= len(source_code)-4
                    or target is None or not 0 <= target <= len(source_code)-8 or (low+target) % 8
                    or load != expected_load or patched != to_thunk
                    # LLD names the patched instruction, not its page. The
                    # erratum can replace a load at page offset 0 or 4.
                    or int(symbol.name.rsplit('_', 1)[1], 16) != victim):
                raise InputError('SR_MODULE_TEXT_BOUNDS: invalid Cortex-A53 linker thunk')


def audit_product_link(
    libraries: Path,
    manifest_path: Path,
    output_dir: Path,
    *,
    product: Mapping[str, Any] | None = None,
    progress_callback: Callable[[Mapping[str, Any]], object] | None = None,
) -> dict[str, Any]:
    """Audit the returned NDK link without printing symbol or digest lists."""

    from .elf_audit import audit_native_elf

    started = time.monotonic()
    _module_progress(
        progress_callback,
        started=started,
        stage="sr-c5-android-audit",
        phase="validate",
        progress=0.0,
    )
    manifest = read_json(manifest_path)
    if manifest.get("schema") != "armport_sr_c5_link_kit_v1":
        raise InputError("SR_MODULE_AUDIT: link-kit manifest schema differs")
    product = profile_from_manifest(manifest, product)
    records = {v["name"]: v for v in product["libraries"]}
    product_libraries = tuple(sorted(records))
    expected_files = set(product_libraries)
    actual_files = {path.name for path in libraries.glob("*.so")}
    reasons: Counter[str] = Counter()
    if actual_files != expected_files:
        reasons["library_set"] += 1
    expected_functions = {
        name: int(manifest["tables"][name]["dispatch_functions"])
        if exports_translated_entries(product, name) else 0
        for name in product_libraries
    }
    sr_functions: dict[str, set[str]] = {}
    runtime_exports: dict[str, set[str]] = {}
    size_rows = ["library\tsection\tbytes"]
    load_segments = 0
    system_dependencies = 0
    for index, library_name in enumerate(product_libraries):
        path = libraries / library_name
        if not path.is_file():
            reasons["missing_library"] += 1
            continue
        native = audit_native_elf(path, required_elf_load_alignment=0x4000)
        load_segments += int(native["checked_segments"])
        for item in native["diagnostics"]:
            reasons[str(item["code"])] += 1
        with path.open("rb") as handle:
            elf = ELFFile(handle)
            if manifest.get('translated_text_only'):
                try:
                    _audit_translated_text_bounds(
                        elf, manifest_path.parent / 'libraries' / safe_library_name(library_name) / 'translated.o',
                        records[library_name]['tag'],
                    )
                except InputError:
                    reasons['translated_text_extent'] += 1
            sections = {section.name for section in elf.iter_sections()}
            if ".sr_map" in sections:
                reasons["instruction_map_shipped"] += 1
            for section in elf.iter_sections():
                if int(section["sh_flags"]) & 0x2 and int(section["sh_size"]) != 0:
                    size_rows.append(
                        f"{library_name}\t{section.name}\t{int(section['sh_size'])}"
                    )
            dynamic = elf.get_section_by_name(".dynamic")
            needed: set[str] = set()
            soname = None
            if dynamic is None:
                reasons["dynamic_section_missing"] += 1
            else:
                for tag in dynamic.iter_tags():
                    if tag.entry.d_tag == "DT_NEEDED":
                        needed.add(str(tag.needed))
                    elif tag.entry.d_tag == "DT_SONAME":
                        soname = str(tag.soname)
            if soname != library_name:
                reasons["soname"] += 1
            product_needed = needed & expected_files
            wanted = set(records[library_name]["dependencies"])
            if product_needed != wanted:
                reasons["product_dependency_graph"] += 1
            if any(name.startswith("libsr") and name not in expected_files for name in needed):
                reasons["extra_sr_dependency"] += 1
            system_dependencies += len(needed - expected_files)

            dynsym = elf.get_section_by_name(".dynsym")
            if dynsym is None:
                reasons["dynamic_symbols_missing"] += 1
                sr_functions[library_name] = set()
                runtime_exports[library_name] = set()
                continue
            defined = [
                symbol for symbol in dynsym.iter_symbols()
                if symbol.name and symbol["st_shndx"] != "SHN_UNDEF"
            ]
            sr_functions[library_name] = {
                symbol.name for symbol in defined if symbol.name.startswith("sr_f_")
            }
            runtime_exports[library_name] = {
                symbol.name for symbol in defined if symbol.name.startswith("sr_rt_")
            }
            protected = {
                symbol.name for symbol in defined
                if symbol.name.startswith("sr_f_")
                and symbol["st_other"]["visibility"] == "STV_PROTECTED"
            }
            if len(sr_functions[library_name]) != expected_functions[library_name]:
                reasons["translated_export_count"] += 1
            if protected != sr_functions[library_name]:
                reasons["translated_export_visibility"] += 1
            if any(
                symbol.name in {
                    "sr_dispatch_call", "sr_dispatch_jump", "sr_resume", "sr_svc", "sr_setjmp",
                }
                for symbol in defined
            ):
                reasons["transfer_stub_export"] += 1
            if any(
                symbol.name.startswith("__aeabi_") for symbol in dynsym.iter_symbols()
                if symbol["st_shndx"] == "SHN_UNDEF"
            ):
                reasons["arm_import"] += 1
        _module_progress(
            progress_callback,
            started=started,
            stage="sr-c5-android-audit",
            phase="libraries",
            progress=10.0 + 80.0 * (index + 1) / len(product_libraries),
            completed=index + 1,
            total=len(product_libraries),
        )
    export_counts = Counter(symbol for values in sr_functions.values() for symbol in values)
    if any(count != 1 for count in export_counts.values()):
        reasons["translated_export_owner"] += 1
    if any(values for owner, values in runtime_exports.items() if owner != product["runtime_owner"]):
        reasons["runtime_export_owner"] += 1
    if not runtime_exports.get(product["runtime_owner"]):
        reasons["runtime_exports_missing"] += 1

    output_dir.mkdir(parents=True, exist_ok=True)
    (output_dir / "size-report.tsv").write_text("\n".join(size_rows) + "\n", encoding="utf-8")
    report: dict[str, Any] = {
        "schema": "armport_sr_c5_android_audit_v1",
        "decision": "PASS" if not reasons else "FAIL",
        "libraries": len(actual_files & expected_files),
        "load_segments": load_segments,
        "translated_exports": sum(len(value) for value in sr_functions.values()),
        "runtime_exports": len(runtime_exports.get(product["runtime_owner"], set())),
        "product_interlibrary_edges": (sum(len(v["dependencies"]) for v in records.values())
                                       if not reasons["product_dependency_graph"] else 0),
        "system_dependencies": system_dependencies,
        "reason_counts": dict(sorted(reasons.items())),
    }
    fields = (
        ("schema", report["schema"]),
        ("decision", report["decision"]),
        ("libraries", report["libraries"]),
        ("load_segments", report["load_segments"]),
        ("translated_exports", report["translated_exports"]),
        ("runtime_exports", report["runtime_exports"]),
        ("product_interlibrary_edges", report["product_interlibrary_edges"]),
        ("system_dependencies", report["system_dependencies"]),
        ("violations", sum(reasons.values())),
        ("reason_counts", ",".join(f"{key}:{value}" for key, value in sorted(reasons.items())) or "-"),
    )
    (output_dir / "audit-summary.tsv").write_text(
        "".join(f"{key}\t{value}\n" for key, value in fields), encoding="utf-8"
    )
    _module_progress(
        progress_callback,
        started=started,
        stage="sr-c5-android-audit",
        phase="complete" if report["decision"] == "PASS" else "failed",
        progress=100.0,
        completed=len(product_libraries),
        total=len(product_libraries),
    )
    return report


def _compile_native(
    compiler: str,
    source: Path,
    output: Path,
    include: Path,
    *,
    c_source: bool,
    extra_flags: Sequence[str] = (),
) -> None:
    command = [
        compiler, "-D_GNU_SOURCE", "-march=armv8-a", "-O2", "-fPIC",
        "-fvisibility=hidden", "-Wall", "-Wextra", "-Werror",
        "-I", str(include),
    ]
    if c_source:
        command[1:1] = ["-std=c11", "-fno-builtin"]
        command.append("-pthread")
    _run(
        [*command, *extra_flags, "-c", str(source), "-o", str(output)],
        reason="SR_MODULE_LINUX_COMPILE",
    )


_M0_HEAP_IMPORTS: Final[Mapping[str, str]] = {
    "calloc": "sr_rt_heap_calloc",
    "free": "sr_rt_heap_free",
    "malloc": "sr_rt_heap_malloc",
    "memalign": "sr_rt_heap_memalign",
    "realloc": "sr_rt_heap_realloc",
}
# Pure memory and string functions: result, then arguments, "p" for a guest address.
_M0_LIBC_IMPORTS: Final[Mapping[str, str]] = {
    "memchr": "pp", "memcmp": "ipp", "memcpy": "ppp", "memmove": "ppp", "memset": "pp",
    "strcasecmp": "ipp", "strcat": "ppp", "strchr": "pp", "strcmp": "ipp", "strcpy": "ppp",
    "strlen": "ip", "strncat": "ppp", "strncmp": "ipp", "strncpy": "ppp", "strrchr": "pp",
    "strstr": "ppp",
}
_M0_NORETURN_IMPORTS: Final = frozenset({"__assert2", "abort", "exit"})


def _m0_stub_body(import_name: str) -> list[str]:
    runtime = _M0_HEAP_IMPORTS.get(import_name)
    before, after = [], []
    if (contract := _M0_LIBC_IMPORTS.get(import_name)) is not None:
        runtime = import_name
        # x28 is the start of the 32-bit address space.
        before = [f"    add x{index}, x28, w{index}, uxtw"
                  for index, kind in enumerate(contract[1:]) if kind == "p"]
        if contract[0] == "p":
            after = ["    sub x16, x0, x28", "    cmp x0, #0", "    csel x0, xzr, x16, eq"]
    if runtime is not None:
        # x10 is the guest LR, x15 the thread context, and q4-q7 contain the
        # guest's callee-saved d8-d15 lanes.  Preserve them across the native
        # runtime helper just as a real marshaling thunk must.
        return [
            "    sub sp, sp, #96",
            "    stp x10, x15, [sp, #0]",
            "    str x30, [sp, #16]",
            "    stp q4, q5, [sp, #32]",
            "    stp q6, q7, [sp, #64]",
            *before,
            f"    bl {runtime}",
            *after,
            "    ldp q6, q7, [sp, #64]",
            "    ldp q4, q5, [sp, #32]",
            "    ldr x30, [sp, #16]",
            "    ldp x10, x15, [sp, #0]",
            "    add sp, sp, #96",
            "    ret",
        ]
    if import_name in _M0_NORETURN_IMPORTS:
        return ["    brk #2"]
    return ["    mov w0, wzr", "    mov w1, wzr", "    ret"]


def _render_m0_stubs(library: str, plan: Mapping[str, Any], *, tag: str | None = None) -> tuple[str, tuple[str, ...]]:
    records = [item for item in plan["trampolines"] if item["image"] == library]
    names = tuple(str(item["symbol"]) for item in records)
    safe = tag if tag is not None else safe_library_name(library)
    bitmap = f"sr_c5_m0_stub_hits_{safe}"
    if not records:
        return '.arch armv8-a\n.section .note.GNU-stack,"",%progbits\n', names
    lines = [
        ".arch armv8-a",
        '.section .bss.sr_c5_m0,"aw",%nobits',
        ".p2align 3",
        f".global {bitmap}",
        f".hidden {bitmap}",
        f"{bitmap}:",
        f".zero {len(records)}",
        ".text",
        ".p2align 2",
    ]
    for index, item in enumerate(records):
        import_name = str(item["symbol"])
        symbol = str(item["thunk_symbol"])
        if not _SAFE_SYMBOL.fullmatch(symbol):
            raise InputError("SR_MODULE_M0: invalid thunk symbol")
        hit_store = ["    mov w16, #1", f"    strb w16, [x17, #{index}]"]
        if index >= 4096:
            hit_store = [f"    movz x16, #{index & 0xffff}",
                         f"    movk x16, #{index >> 16}, lsl #16",
                         "    add x17, x17, x16", "    mov w16, #1", "    strb w16, [x17]"]
        lines += [
            f".global {symbol}", f".hidden {symbol}", f".type {symbol}, %function",
            f"{symbol}:",
            f"    adrp x17, {bitmap}",
            f"    add x17, x17, :lo12:{bitmap}",
            *hit_store,
            *_m0_stub_body(import_name),
            f".size {symbol}, .-{symbol}",
        ]
    lines.append('.section .note.GNU-stack,"",%progbits')
    return "\n".join(lines) + "\n", names


def _render_m0_control(
    library: str,
    names: Sequence[str],
    *,
    prepare_boundary: bool,
    boundary_low: int,
    boundary_high: int,
    tag: str | None = None,
) -> str:
    safe = tag if tag is not None else safe_library_name(library)
    quoted = ",".join(json.dumps(name) for name in names)
    declarations = (f'extern uint8_t sr_c5_m0_stub_hits_{safe}[] __attribute__((visibility("hidden")));\n'
                    f'static const char *const sr_c5_m0_stub_names_{safe}[] = {{{quoted}}};') if names else ""
    hit_body = (f"return index < UINT32_C({len(names)}) ? sr_c5_m0_stub_hits_{safe}[index] : 0;"
                if names else "(void) index; return 0;")
    name_body = (f"return index < UINT32_C({len(names)}) ? sr_c5_m0_stub_names_{safe}[index] : 0;"
                 if names else "(void) index; return 0;")
    prepare = ""
    if prepare_boundary:
        prepare = f"""
    static int prepared;
    if (!prepared) {{
        int status = sr_rt_window_commit(UINT32_C(0x{boundary_low:08x}),
                                         UINT32_C(0x{boundary_high:08x}),
                                         SR_PROT_READ_WRITE);
        if (status != 0) return status;
        status = sr_boundary_data_initialize((uint8_t *)sr_rt_window_base());
        if (status != 0) return status;
        prepared = 1;
    }}
"""
    return f"""#include "sr_runtime.h"
#include <stdint.h>

extern const struct sr_runtime_tables sr_library_tables __attribute__((visibility("hidden")));
extern int sr_boundary_data_initialize(uint8_t *);
{declarations}

__attribute__((visibility("default"))) int sr_c5_m0_run_{safe}(void) {{{prepare}
    return sr_rt_run_guest_initializers(&sr_library_tables);
}}

__attribute__((visibility("default"))) uint32_t sr_c5_m0_stub_count_{safe}(void) {{
    return UINT32_C({len(names)});
}}

__attribute__((visibility("default"))) uint32_t sr_c5_m0_stub_hit_{safe}(uint32_t index) {{
    {hit_body}
}}

__attribute__((visibility("default"))) const char *sr_c5_m0_stub_name_{safe}(uint32_t index) {{
    {name_body}
}}
"""


def build_linux_flavor(link_kit: Path, output: Path) -> dict[str, Any]:
    """Compile and link the supplied product's host-executable SR-C5 flavor."""

    if platform.machine() != "aarch64":
        raise ToolchainError("SR_MODULE_HOST: Linux flavor requires AArch64")
    output = output.resolve()
    if output.exists():
        raise InputError(f"SR_MODULE_LINUX_OUTPUT: output exists: {output}")
    objects = output / "objects"
    libraries = output / "libraries"
    objects.mkdir(parents=True)
    libraries.mkdir()
    compiler = _require_tool("gcc")
    archiver = _require_tool("ar")
    include = link_kit / "include"
    runtime = link_kit / "runtime"
    plan = load_thunk_plan(link_kit / "thunk-plan.json")
    product = profile_from_manifest(read_json(link_kit / "manifest.json"))
    records = {v["name"]: v for v in product["libraries"]}
    order = product_link_order(product)

    runtime_objects: list[Path] = []
    for name in (
        "sr_log.c", "sr_live.c", "sr_window.c", "sr_heap.c", "sr_thread.c", "sr_dispatch.c",
        "sr_ehabi.c", "sr_trap.c", "sr_init.c", "sr_runtime_layout.c", "sr_variants.c",
        "sr_entry.S",
    ):
        target = objects / f"runtime-{Path(name).stem}.o"
        _compile_native(
            compiler,
            runtime / name,
            target,
            include,
            c_source=name.endswith(".c"),
            extra_flags=("-DSR_M0_DIAGNOSTIC",)
            if name in {"sr_init.c", "sr_trap.c"} else (),
        )
        runtime_objects.append(target)
    runtime_archive = output / "libsr_runtime.a"
    _run(
        [archiver, "rcsD", str(runtime_archive), *map(str, runtime_objects)],
        reason="SR_MODULE_LINUX_ARCHIVE",
    )
    common_objects: dict[str, Path] = {}
    for name in ("sr_stubs.S", "sr_library_ctor.c", "sr_lookup_forwarders.S"):
        target = objects / f"common-{Path(name).stem}.o"
        _compile_native(compiler, runtime / name, target, include, c_source=name.endswith(".c"))
        common_objects[name] = target
    for name in ("sr_thunk_support.c", "sr_boundary_data.c"):
        target = objects / f"shared-{Path(name).stem}.o"
        _compile_native(
            compiler, link_kit / "shared" / name, target, include, c_source=True,
        )
        common_objects[name] = target

    owner_objects: dict[str, list[Path]] = {}
    control_objects: dict[str, Path] = {}
    owner_names: dict[str, tuple[str, ...]] = {}
    generated = output / "generated"
    generated.mkdir()
    boundary_low = int(plan["slot_base"]) & ~(SR_WINDOW_GRANULE - 1)
    boundary_high = _granule(int(plan["data_backing_end"]))
    for library_name in order:
        safe = safe_library_name(library_name)
        tag = records[library_name]["tag"]
        directory = link_kit / "libraries" / safe
        values = []
        stub_source, owner_names[safe] = _render_m0_stubs(library_name, plan, tag=tag)
        (generated / f"{safe}-m0-stubs.S").write_text(stub_source, encoding="utf-8")
        control_source = _render_m0_control(
            library_name,
            owner_names[safe],
            prepare_boundary=library_name == product["boundary_owner"],
            boundary_low=boundary_low,
            boundary_high=boundary_high,
            tag=tag,
        )
        (generated / f"{safe}-m0-control.c").write_text(control_source, encoding="utf-8")
        # M0 binds every import to the generated benign/reference stub below.
        # The full kit's sr_thunks.c contains Android hostcall bodies and must
        # remain an Android-link input only; compiling it here would add host
        # platform dependencies without participating in M0 dispatch.
        sources = (
            generated / f"{safe}-m0-stubs.S",
            directory / "sr_trampolines.c",
        )
        for index, source in enumerate(sources):
            name = source.name
            target = objects / f"{safe}-{Path(name).stem}-{name[-1].lower()}.o"
            _compile_native(
                compiler, source, target, include, c_source=name.endswith(".c"),
            )
            values.append(target)
        owner_objects[safe] = values
        control = objects / f"{safe}-m0-control.o"
        _compile_native(
            compiler, generated / f"{safe}-m0-control.c", control, include, c_source=True,
        )
        control_objects[safe] = control

    for library_name in order:
        safe = safe_library_name(library_name)
        tag = records[library_name]["tag"]
        directory = link_kit / "libraries" / safe
        if (directory / "exports.map").is_file():
            version_script = generated / f"{safe}-exports.map"
            version_script.write_text(
                render_product_version_script(product, library_name, m0_controls=True), encoding="utf-8")
        else:
            version_script = link_kit / records[library_name]["legacy_version_script"]
        command = [
            compiler, "-shared", "-Wl,--no-undefined", "-Wl,-z,relro", "-Wl,-z,now",
            "-Wl,--build-id=none", f"-Wl,-soname,{library_name}",
            f"-Wl,--version-script={version_script}",
            str(directory / "text-begin.o"), str(directory / "translated.o"),
            str(directory / "text-end.o"),
            str(directory / "direct-imports.o"), *map(str, owner_objects[safe]),
            str(directory / "tables.o"),
            str(control_objects[safe]), str(common_objects["sr_stubs.S"]),
            str(common_objects["sr_library_ctor.c"]),
        ]
        if library_name == product["runtime_owner"]:
            command += ["-Wl,--whole-archive", str(runtime_archive), "-Wl,--no-whole-archive"]
        if library_name == product["boundary_owner"]:
            command += [str(common_objects["sr_thunk_support.c"]), str(common_objects["sr_boundary_data.c"])]
        if library_name in product["lookup_owners"]:
            command.append(str(common_objects["sr_lookup_forwarders.S"]))
        command += [f"-Wl,--defsym=sr_{tag}_text_end_size=sr_{tag}_text_end-sr_{tag}_text_begin",
                    "-L", str(libraries), "-Wl,--no-as-needed",
                    *(f"-l:{dep}" for dep in records[library_name]["dependencies"]),
                    "-Wl,-rpath,$ORIGIN", "-pthread", "-ldl", "-o", str(libraries / library_name)]
        _run(command, reason="SR_MODULE_LINUX_LINK")

    loader = output / "sr-c5-linux-loader"
    root = Path(__file__).resolve().parents[2]
    _run(
        [
            compiler, "-std=c11", "-Wall", "-Wextra", "-Werror",
            str(root / "native" / "sr_module" / "linux-loader.c"), "-ldl", "-o", str(loader),
        ],
        reason="SR_MODULE_LINUX_LOADER",
    )
    executed = subprocess.run(
        [str(loader), str(libraries),
         *(value for name in (product["boundary_owner"], *(v for v in order if v != product["boundary_owner"]))
           for value in (name, name, records[name]["tag"]))],
        check=False, capture_output=True, text=True,
    )
    if executed.returncode or "SR-C5 Linux load PASS" not in executed.stdout:
        detail = (executed.stderr or executed.stdout).strip().splitlines()[-1:] or [f"loader exited {executed.returncode}"]
        raise ToolchainError(f"SR_MODULE_LINUX_LOAD: {detail[0]}")
    stub_rows = []
    for line in executed.stdout.splitlines():
        fields = line.split("\t")
        if fields[:1] == ["STUB"]:
            if len(fields) != 3:
                raise ToolchainError("SR_MODULE_LINUX_LOAD: malformed stub record")
            stub_rows.append((fields[1], fields[2]))
    (output / "stub-imports.tsv").write_text(
        "owner\timport\n" + "".join(f"{owner}\t{name}\n" for owner, name in stub_rows),
        encoding="utf-8",
    )
    report = {
        "schema": "armport_sr_c5_linux_link_v1",
        "decision": "PASS",
        "libraries": len(records),
        "load_runs": 1,
        "initializers": "PASS",
        "stub_serviced_imports": len(stub_rows),
    }
    write_json(output / "link-summary.json", report)
    return report

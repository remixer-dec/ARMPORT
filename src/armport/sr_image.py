"""SR-C2 guest-image prelinking and boundary-object construction."""

from __future__ import annotations

import gzip
import hashlib
import json
import shutil
import struct
from collections import Counter
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Final

from elftools.elf.dynamic import DynamicSegment
from elftools.elf.elffile import ELFFile
from elftools.elf.relocation import RelocationSection

from .errors import InputError
from .io import atomic_bytes_once, read_json, stable_digest, write_json, write_jsonl
from .sr_support import (
    SR_SUPPORT_TABLE_SECTION,
    SupportLoadRange,
    fill_support_image_table,
    locate_support_image_table,
    support_image_table_ranges,
)


SR_IMAGE_SCHEMA_VERSION: Final = 1
SR_BOUNDARY_AREA_LOW: Final = 0x0001_0000
SR_BOUNDARY_AREA_HIGH: Final = 0x0100_0000
SR_IMAGE_RELOCATION_TYPES: Final = {
    2: "R_ARM_ABS32",
    21: "R_ARM_GLOB_DAT",
    22: "R_ARM_JUMP_SLOT",
    23: "R_ARM_RELATIVE",
}
SR_BOUNDARY_CLASSES: Final = {"G2G", "IMPORT", "DATA", "WEAK_ABSENT"}
_EXPORTED_BINDINGS: Final = frozenset({"STB_GLOBAL", "STB_WEAK", "STB_GNU_UNIQUE", "STB_LOOS"})
_DF_SYMBOLIC: Final = 0x2


@dataclass(frozen=True, slots=True)
class SrGuestImageSpec:
    name: str
    source: Path
    guest_base: int

    def __post_init__(self) -> None:
        if not self.name or not self.source.is_file() or self.guest_base % 0x10000:
            raise InputError("SR_IMAGE_SPEC: image specification is invalid")


@dataclass(frozen=True, slots=True)
class SrBoundaryBinding:
    symbol: str
    boundary_class: str
    guest_address: int
    size: int = 0
    contents: bytes = b""
    target_image: str | None = None
    target_symbol: str | None = None

    def __post_init__(self) -> None:
        if (
            not self.symbol
            or self.boundary_class not in SR_BOUNDARY_CLASSES
            or not 0 <= self.guest_address <= 0xFFFF_FFFF
            or self.size < 0
            or len(self.contents) > self.size
        ):
            raise InputError("SR_IMAGE_BOUNDARY: binding is invalid")
        if self.boundary_class == "WEAK_ABSENT" and self.guest_address != 0:
            raise InputError("SR_IMAGE_BOUNDARY: weak-absent address must be zero")
        if self.boundary_class in {"IMPORT", "DATA"} and not (
            SR_BOUNDARY_AREA_LOW <= self.guest_address < SR_BOUNDARY_AREA_HIGH
        ):
            raise InputError("SR_IMAGE_BOUNDARY: runtime object is outside boundary area")
        if self.boundary_class == "G2G" and (
            not self.target_image or not self.target_symbol
        ):
            raise InputError("SR_IMAGE_BOUNDARY: G2G target is incomplete")


def run_sr_image(
    specs: Sequence[SrGuestImageSpec],
    output_dir: Path,
    *,
    boundary_ledger: Path | None = None,
    progress_callback: Callable[[Mapping[str, Any]], object] | None = None,
) -> dict[str, Any]:
    """Publish a deterministic relocation plan and prelink when fully bound."""

    output_dir = output_dir.resolve()
    if output_dir.exists() and any(output_dir.iterdir()):
        raise InputError(f"SR_IMAGE_OUTPUT: output namespace is not empty: {output_dir}")
    output_dir.mkdir(parents=True, exist_ok=True)
    _image_progress(progress_callback, "relocation-plan", 0.0)
    plan = relocation_plan(specs)
    records = plan.pop("records")
    required = plan.pop("required_boundary_symbols")
    write_jsonl(output_dir / "relocation-plan.jsonl", records)
    write_jsonl(output_dir / "required-boundary-symbols.jsonl", required)
    plan_summary = {**plan, "required_boundary_symbols": len(required)}
    write_json(output_dir / "relocation-plan-summary.json", plan_summary)
    if boundary_ledger is not None and plan["decision"] == "BLOCKED_ON_SYMBOL_PREEMPTION":
        _image_progress(progress_callback, "blocked", 100.0)
        raise InputError("SR_IMAGE_SYMBOL_PREEMPTION: see relocation-plan.jsonl")
    if boundary_ledger is None:
        result = {
            "schema_version": SR_IMAGE_SCHEMA_VERSION,
            "decision": plan["decision"],
            "plan": plan_summary,
            "prelinked": False,
        }
        write_json(output_dir / "sr-c2-run-summary.json", result)
        _image_progress(progress_callback, "blocked", 100.0)
        return result
    _image_progress(progress_callback, "prelink", 25.0)
    ledger = load_boundary_ledger(boundary_ledger)
    resolution = _resolve_plan_bindings(required, ledger)
    write_json(output_dir / "relocation-resolution-summary.json", resolution)
    if resolution["decision"] != "READY":
        raise InputError(
            f"SR_IMAGE_BOUNDARY: {resolution['missing_symbols']} required bindings are missing"
        )
    built = build_guest_images(
        specs, ledger, output_dir / "prelinked",
    )
    result = {
        "schema_version": SR_IMAGE_SCHEMA_VERSION,
        "decision": built["decision"],
        "plan": plan_summary,
        "plan_resolution": resolution,
        "prelinked": True,
        "build": built,
    }
    write_json(output_dir / "sr-c2-run-summary.json", result)
    _image_progress(progress_callback, "complete", 100.0)
    return result


def _resolve_plan_bindings(
    required: Sequence[Mapping[str, Any]],
    bindings: Mapping[str, SrBoundaryBinding],
) -> dict[str, Any]:
    required_symbols = {str(item.get("symbol", "")) for item in required}
    missing = required_symbols - set(bindings)
    return {
        "schema_version": SR_IMAGE_SCHEMA_VERSION,
        "decision": "READY" if not missing else "BLOCKED_ON_SR_BOUNDARY",
        "required_symbols": len(required_symbols),
        "bound_symbols": len(required_symbols - missing),
        "missing_symbols": len(missing),
    }


def _image_progress(
    callback: Callable[[Mapping[str, Any]], object] | None,
    phase: str,
    progress: float,
) -> None:
    if callback is None:
        return
    try:
        callback({
            "stage": "sr-c2-image-builder",
            "phase": phase,
            "progress": progress,
            "total_progress_all_tasks": progress,
            "cpus_active": 1,
            "cpus_total": 1,
        })
    except Exception:
        pass


def relocation_plan(specs: Sequence[SrGuestImageSpec]) -> dict[str, Any]:
    """Inventory every supported relocation without assigning host imports."""

    exports = _guest_exports(specs)
    records: list[dict[str, Any]] = []
    counts: Counter[str] = Counter()
    required: dict[str, dict[str, Any]] = {}
    unsupported: Counter[str] = Counter()
    for spec in specs:
        for relocation in _relocations(spec):
            kind = relocation["type"]
            symbol = relocation["symbol"]
            classification = ""
            target_image = None
            competing_images = ()
            if kind == "R_ARM_RELATIVE":
                classification = "RELATIVE"
            elif symbol and relocation["defined"]:
                competing_images = _competing_definitions(spec, relocation, exports)
                classification = "BLOCKED_SYMBOL_PREEMPTION" if competing_images else "INTERNAL"
            elif symbol and len([
                value for value in exports.get(symbol, ()) if value[0] != spec.name
            ]) == 1:
                classification = "G2G"
                target_image = next(
                    value[0] for value in exports[symbol] if value[0] != spec.name
                )
            elif symbol:
                support = _support_symbol(symbol)
                classification = (
                    "REQUIRES_SR_C1" if support else
                    "UNCLASSIFIED_WEAK" if relocation["weak"] else "UNCLASSIFIED"
                )
                required.setdefault(symbol, {
                    "symbol": symbol,
                    "suggested_class": (
                        "G2G_SR_C1" if support else
                        "WEAK_ABSENT" if relocation["weak"] else "IMPORT_OR_DATA"
                    ),
                    "relocation_types": set(),
                    "importers": set(),
                })
                required[symbol]["relocation_types"].add(kind)
                required[symbol]["importers"].add(spec.name)
            else:
                unsupported[kind] += 1
                classification = "UNSUPPORTED"
            counts[classification] += 1
            records.append({
                "library": spec.name,
                "offset": relocation["offset"],
                "type": kind,
                "symbol": symbol,
                "classification": classification,
                "target_image": target_image,
                **({"competing_images": list(competing_images)} if competing_images else {}),
            })
    required_records = []
    for symbol in sorted(required):
        item = required[symbol]
        required_records.append({
            "symbol": symbol,
            "suggested_class": item["suggested_class"],
            "relocation_types": sorted(item["relocation_types"]),
            "importers": sorted(item["importers"]),
        })
    decision = "READY"
    if counts["BLOCKED_SYMBOL_PREEMPTION"]:
        decision = "BLOCKED_ON_SYMBOL_PREEMPTION"
    elif required_records or unsupported:
        decision = "BLOCKED_ON_SR_C1_SR_D1"
    return {
        "schema_version": SR_IMAGE_SCHEMA_VERSION,
        "decision": decision,
        "images": len(specs),
        "relocations": len(records),
        "classification_counts": dict(sorted(counts.items())),
        "unsupported_types": dict(sorted(unsupported.items())),
        "required_boundary_symbols": required_records,
        "records": records,
    }


def load_boundary_ledger(path: Path) -> dict[str, SrBoundaryBinding]:
    value = read_json(path)
    if value.get("schema_version") != 1 or not isinstance(value.get("bindings"), list):
        raise InputError("SR_IMAGE_BOUNDARY: ledger schema is invalid")
    result = {}
    for record in value["bindings"]:
        try:
            binding = SrBoundaryBinding(
                symbol=str(record["symbol"]),
                boundary_class=str(record["class"]),
                guest_address=int(record.get("guest_address", 0)),
                size=int(record.get("size", 0)),
                contents=bytes.fromhex(str(record.get("contents", ""))),
                target_image=record.get("target_image"),
                target_symbol=record.get("target_symbol"),
            )
        except (KeyError, TypeError, ValueError) as failure:
            raise InputError("SR_IMAGE_BOUNDARY: ledger record is invalid") from failure
        if binding.symbol in result:
            raise InputError("SR_IMAGE_BOUNDARY: duplicate symbol")
        result[binding.symbol] = binding
    return result


def build_guest_images(
    specs: Sequence[SrGuestImageSpec],
    bindings: Mapping[str, SrBoundaryBinding],
    output_dir: Path,
) -> dict[str, Any]:
    """Prelink every image after complete relocation classification."""

    output_dir = output_dir.resolve()
    if output_dir.exists() and any(output_dir.iterdir()):
        raise InputError(f"SR_IMAGE_OUTPUT: output namespace is not empty: {output_dir}")
    output_dir.mkdir(parents=True, exist_ok=True)
    _validate_image_specs(specs)
    exports = _guest_exports(specs)
    image_bases = {spec.name: spec.guest_base for spec in specs}
    # The SR-C1 support image answers __gnu_Unwind_Find_exidx from a table of
    # every guest image's load ranges; it is filled here, at prelink time.
    table_ranges = support_image_table_ranges(
        [(spec.name, spec.source, spec.guest_base) for spec in specs]
    ) if any(_has_image_table(spec) for spec in specs) else []
    staging = output_dir / ".sr-c2-staging"
    staging.mkdir()
    committed = False
    try:
        summaries = []
        for spec in specs:
            summary = _build_one(spec, bindings, exports, image_bases, staging, table_ranges)
            summaries.append(summary)
        boundary = build_boundary_objects(bindings, staging / "sr-boundary-objects.bin")
        report = {
            "schema_version": SR_IMAGE_SCHEMA_VERSION,
            "decision": "PASS",
            "images": summaries,
            "boundary_objects": boundary,
        }
        report["artifact_identity"] = stable_digest({
            "schema": "sr_c2_prelinked_images_v1",
            "images": [item["artifact_identity"] for item in summaries],
            "boundary_objects": boundary["artifact_identity"],
        })
        write_json(staging / "sr-c2-summary.json", report)
        for item in staging.iterdir():
            item.replace(output_dir / item.name)
        committed = True
    except Exception:
        # Keep rejected bytes available for diagnosis, but never expose a
        # partially materialized .srimg at the artifact root.
        raise
    finally:
        if staging.exists() and committed:
            shutil.rmtree(staging)
    return report


def _validate_image_specs(specs: Sequence[SrGuestImageSpec]) -> None:
    if not specs or len({spec.name for spec in specs}) != len(specs):
        raise InputError("SR_IMAGE_SPEC: image names must be unique")
    spans: list[tuple[int, int, str]] = []
    for spec in specs:
        with spec.source.open("rb") as handle:
            elf = ELFFile(handle)
            loads = [segment for segment in elf.iter_segments() if segment["p_type"] == "PT_LOAD"]
            if not loads:
                raise InputError(f"SR_IMAGE_LOAD: {spec.name} has no load segments")
            low = min(int(segment["p_vaddr"]) for segment in loads)
            high = max(
                int(segment["p_vaddr"]) + int(segment["p_memsz"]) for segment in loads
            )
            if low != 0 or high <= 0 or high > 0x1_0000_0000 - spec.guest_base:
                raise InputError(f"SR_IMAGE_LOAD: {spec.name} span is incompatible with fixed base")
            spans.append((spec.guest_base, spec.guest_base + high, spec.name))
    spans.sort()
    for left, right in zip(spans, spans[1:]):
        if left[1] > right[0]:
            raise InputError(f"SR_IMAGE_LOAD: guest image spans overlap ({left[2]}, {right[2]})")


def _build_one(
    spec: SrGuestImageSpec,
    bindings: Mapping[str, SrBoundaryBinding],
    exports: Mapping[str, Sequence[tuple[str, int]]],
    image_bases: Mapping[str, int],
    output_dir: Path,
    table_ranges: Sequence[SupportLoadRange] = (),
) -> dict[str, Any]:
    with spec.source.open("rb") as handle:
        elf = ELFFile(handle)
        has_image_table = elf.get_section_by_name(SR_SUPPORT_TABLE_SECTION) is not None
        loads = [segment for segment in elf.iter_segments() if segment["p_type"] == "PT_LOAD"]
        if not loads:
            raise InputError("SR_IMAGE_LOAD: image has no load segments")
        low = min(int(segment["p_vaddr"]) for segment in loads)
        high = max(int(segment["p_vaddr"]) + int(segment["p_memsz"]) for segment in loads)
        if low != 0 or high > 0x1_0000_0000 - spec.guest_base:
            raise InputError("SR_IMAGE_LOAD: image span is incompatible with fixed base")
        image = bytearray(high - low)
        segments = []
        loaded_ranges = []
        previous_end = 0
        for segment in sorted(loads, key=lambda item: int(item["p_vaddr"])):
            start = int(segment["p_vaddr"]) - low
            segment_end = start + int(segment["p_memsz"])
            if start < previous_end:
                raise InputError("SR_IMAGE_LOAD: PT_LOAD segments overlap")
            data = segment.data()
            image[start:start + len(data)] = data
            loaded_ranges.append((start, segment_end))
            previous_end = segment_end
            segments.append({
                "rva": int(segment["p_vaddr"]),
                "filesz": int(segment["p_filesz"]),
                "memsz": int(segment["p_memsz"]),
                "flags": int(segment["p_flags"]),
                "align": int(segment["p_align"]),
            })
    audits = []
    relocation_offsets: set[int] = set()
    for relocation in _relocations(spec):
        offset = relocation["offset"] - low
        if relocation["offset"] in relocation_offsets:
            raise InputError("SR_IMAGE_RELOCATION: duplicate relocation target")
        relocation_offsets.add(relocation["offset"])
        if offset < 0 or offset + 4 > len(image) or not any(
            start <= offset and offset + 4 <= end for start, end in loaded_ranges
        ):
            raise InputError("SR_IMAGE_RELOCATION: target is outside mapped image")
        addend = int.from_bytes(image[offset:offset + 4], "little")
        kind = relocation["type"]
        symbol = relocation["symbol"]
        classification = kind
        if kind == "R_ARM_RELATIVE":
            if relocation["symbol_index"] != 0:
                raise InputError("SR_IMAGE_RELOCATION: relative relocation names a symbol")
            result = (spec.guest_base + addend) & 0xFFFF_FFFF
        else:
            target, classification = _resolve_symbol(
                spec, relocation, bindings, exports, image_bases,
            )
            result = target if kind in {"R_ARM_GLOB_DAT", "R_ARM_JUMP_SLOT"} else (
                target + addend
            ) & 0xFFFF_FFFF
        image[offset:offset + 4] = struct.pack("<I", result)
        audits.append({
            "library": spec.name,
            "offset": relocation["offset"],
            "type": kind,
            "symbol": symbol,
            "class": classification,
            "result": result,
        })
    filled_ranges = 0
    if has_image_table:
        table_rva, _ = locate_support_image_table(spec.source)
        if not table_ranges:
            raise InputError("SR_IMAGE_TABLE: support image table has no guest ranges")
        fill_support_image_table(image, table_rva - low, table_ranges)
        filled_ranges = len(table_ranges)
    image_path = output_dir / f"{spec.name}.srimg"
    if not atomic_bytes_once(image_path, image):
        raise InputError("SR_IMAGE_OUTPUT: image already exists")
    audit_path = output_dir / f"{spec.name}.relocations.jsonl.gz"
    _write_jsonl_gzip(audit_path, audits)
    identity = stable_digest({
        "schema": "sr_guest_image_v1",
        "library": spec.name,
        "guest_base": spec.guest_base,
        "image_sha256": hashlib.sha256(image).hexdigest(),
        "relocations": len(audits),
    })
    manifest = {
        "schema_version": SR_IMAGE_SCHEMA_VERSION,
        "library": spec.name,
        "guest_base": spec.guest_base,
        "rva_low": low,
        "rva_high": high,
        "image_bytes": len(image),
        "segments": segments,
        "relocations": len(audits),
        "artifact_identity": identity,
    }
    relro = _relro_range(spec.source)
    if relro is not None:
        manifest["relro"] = {"rva": relro[0], "size": relro[1]}
    if has_image_table:
        manifest["image_table_ranges"] = filled_ranges
    write_json(output_dir / f"{spec.name}.srimg.json", manifest)
    return manifest


def _has_image_table(spec: SrGuestImageSpec) -> bool:
    with spec.source.open("rb") as handle:
        return ELFFile(handle).get_section_by_name(SR_SUPPORT_TABLE_SECTION) is not None


def _resolve_symbol(
    spec: SrGuestImageSpec,
    relocation: Mapping[str, Any],
    bindings: Mapping[str, SrBoundaryBinding],
    exports: Mapping[str, Sequence[tuple[str, int]]],
    image_bases: Mapping[str, int],
) -> tuple[int, str]:
    symbol = str(relocation["symbol"])
    if relocation["defined"]:
        competing_images = _competing_definitions(spec, relocation, exports)
        if competing_images:
            raise InputError(f"SR_IMAGE_SYMBOL_PREEMPTION: {spec.name}:{symbol} has competing "
                             f"guest definitions in {', '.join(competing_images)}")
        return (spec.guest_base + int(relocation["symbol_value"])) & 0xFFFF_FFFF, "INTERNAL"
    binding = bindings.get(symbol)
    if binding is None:
        raise InputError(f"SR_IMAGE_UNRESOLVED: {spec.name}:{symbol}")
    if binding.boundary_class == "G2G":
        candidates = [
            value for value in exports.get(binding.target_symbol or "", ())
            if value[0] == binding.target_image
        ]
        if len(candidates) != 1:
            raise InputError("SR_IMAGE_G2G: target export is absent")
        exported = candidates[0]
        image_base = image_bases.get(exported[0])
        if image_base is None:
            raise InputError("SR_IMAGE_G2G: target image base is absent")
        return (image_base + exported[1]) & 0xFFFF_FFFF, "G2G"
    return binding.guest_address, binding.boundary_class


def _competing_definitions(
    spec: SrGuestImageSpec,
    relocation: Mapping[str, Any],
    exports: Mapping[str, Sequence[tuple[str, int]]],
) -> tuple[str, ...]:
    if not relocation.get("preemptible_definition"):
        return ()
    # The image list provides placement, not the guest loader's lookup scope.
    # Refuse competing visible definitions until precedence is established.
    return tuple(sorted({name for name, _ in exports.get(relocation["symbol"], ())
                         if name != spec.name}))


def _guest_exports(specs: Sequence[SrGuestImageSpec]) -> dict[str, tuple[tuple[str, int], ...]]:
    collected: dict[str, list[tuple[str, int]]] = {}
    for spec in specs:
        with spec.source.open("rb") as handle:
            elf = ELFFile(handle)
            dynsym = elf.get_section_by_name(".dynsym")
            if dynsym is None:
                continue
            for symbol in dynsym.iter_symbols():
                name = symbol.name
                if (not name or symbol["st_shndx"] == "SHN_UNDEF"
                        or symbol["st_info"]["bind"] not in _EXPORTED_BINDINGS
                        or symbol["st_other"]["visibility"] not in {"STV_DEFAULT", "STV_PROTECTED"}):
                    continue
                value = (spec.name, int(symbol["st_value"]))
                values = collected.setdefault(name, [])
                if value not in values:
                    values.append(value)
    return {
        name: tuple(sorted(values)) for name, values in collected.items()
    }


# pyelftools versions differ in which Android constants they name.
_PACKED_RELOCATION_SECTIONS = {
    19: 'SHT_RELR',
    0x60000001: 'SHT_ANDROID_REL',
    0x60000002: 'SHT_ANDROID_RELA',
    0x6fffff00: 'SHT_ANDROID_RELR',
}
_PACKED_RELOCATION_TAGS = {
    35: 'DT_RELRSZ', 36: 'DT_RELR', 37: 'DT_RELRENT',
    0x6000000f: 'DT_ANDROID_REL', 0x60000010: 'DT_ANDROID_RELSZ',
    0x60000011: 'DT_ANDROID_RELA', 0x60000012: 'DT_ANDROID_RELASZ',
    0x6fffe000: 'DT_ANDROID_RELR', 0x6fffe001: 'DT_ANDROID_RELRSZ',
    0x6fffe003: 'DT_ANDROID_RELRENT', 0x6fffe005: 'DT_ANDROID_RELRCOUNT',
}


def reject_packed_relocations(elf):
    """Refuse images whose packed relocations the guest loader cannot apply."""
    def reject(value, types):
        name = types.get(value, value)
        if name in types.values():
            raise InputError(f'SR_IMAGE_PACKED_RELOCATIONS: unsupported {name}')

    for section in elf.iter_sections():
        reject(section['sh_type'], _PACKED_RELOCATION_SECTIONS)
    # A stripped image may have no section headers.
    for segment in elf.iter_segments():
        if isinstance(segment, DynamicSegment):
            for tag in segment.iter_tags():
                reject(tag.entry.d_tag, _PACKED_RELOCATION_TAGS)


def _relocations(spec: SrGuestImageSpec) -> list[dict[str, Any]]:
    records = []
    with spec.source.open("rb") as handle:
        elf = ELFFile(handle)
        reject_packed_relocations(elf)
        symbolic = any(
            tag.entry.d_tag == "DT_SYMBOLIC"
            or (tag.entry.d_tag == "DT_FLAGS" and int(tag.entry.d_val) & _DF_SYMBOLIC)
            for segment in elf.iter_segments() if isinstance(segment, DynamicSegment)
            for tag in segment.iter_tags()
        )
        for section in elf.iter_sections():
            if not isinstance(section, RelocationSection):
                continue
            symbols = elf.get_section(section["sh_link"])
            for relocation in section.iter_relocations():
                type_number = int(relocation["r_info_type"])
                type_name = SR_IMAGE_RELOCATION_TYPES.get(type_number)
                if type_name is None:
                    raise InputError(f"SR_IMAGE_RELOCATION: unsupported ARM type {type_number}")
                symbol = symbols.get_symbol(relocation["r_info_sym"])
                info = symbol["st_info"]
                defined = symbol["st_shndx"] != "SHN_UNDEF"
                records.append({
                    "offset": int(relocation["r_offset"]),
                    "symbol_index": int(relocation["r_info_sym"]),
                    "type": type_name,
                    "symbol": symbol.name,
                    "symbol_value": int(symbol["st_value"]),
                    "defined": defined,
                    "preemptible_definition": (
                        defined and not symbolic
                        and info["bind"] in _EXPORTED_BINDINGS
                        and symbol["st_other"]["visibility"] == "STV_DEFAULT"
                    ),
                    "weak": info["bind"] == "STB_WEAK",
                    "symbol_type": info["type"],
                })
    records.sort(key=lambda item: (item["offset"], item["type"], item["symbol"]))
    return records


def _relro_range(source: Path) -> tuple[int, int] | None:
    with source.open("rb") as handle:
        elf = ELFFile(handle)
        for segment in elf.iter_segments():
            if segment["p_type"] in {"PT_GNU_RELRO", 0x6474E552}:
                return int(segment["p_vaddr"]), int(segment["p_memsz"])
    return None


def build_boundary_objects(
    bindings: Mapping[str, SrBoundaryBinding],
    output: Path,
) -> dict[str, Any]:
    materialized = [
        binding for binding in bindings.values()
        if binding.boundary_class in {"IMPORT", "DATA"}
    ]
    if not materialized:
        output.write_bytes(b"")
        return {
            "base": SR_BOUNDARY_AREA_LOW,
            "bytes": 0,
            "objects": 0,
            "artifact_identity": stable_digest({"schema": "sr_boundary_objects_v1", "bytes": ""}),
        }
    high = max(binding.guest_address + max(binding.size, 8 if binding.boundary_class == "IMPORT" else 0)
               for binding in materialized)
    if high > SR_BOUNDARY_AREA_HIGH:
        raise InputError("SR_IMAGE_BOUNDARY: objects exceed boundary area")
    data = bytearray(high - SR_BOUNDARY_AREA_LOW)
    occupied: list[tuple[int, int, str]] = []
    for binding in sorted(materialized, key=lambda item: (item.guest_address, item.symbol)):
        size = max(binding.size, 8 if binding.boundary_class == "IMPORT" else 0)
        start = binding.guest_address - SR_BOUNDARY_AREA_LOW
        end = start + size
        if any(start < other_end and end > other_start for other_start, other_end, _ in occupied):
            raise InputError("SR_IMAGE_BOUNDARY: runtime objects overlap")
        occupied.append((start, end, binding.symbol))
        data[start:start + len(binding.contents)] = binding.contents
    output.write_bytes(data)
    identity = stable_digest({
        "schema": "sr_boundary_objects_v1",
        "content_sha256": hashlib.sha256(data).hexdigest(),
        "objects": [(item.symbol, item.boundary_class, item.guest_address, item.size)
                    for item in sorted(materialized, key=lambda value: value.symbol)],
    })
    return {
        "base": SR_BOUNDARY_AREA_LOW,
        "bytes": len(data),
        "objects": len(materialized),
        "artifact_identity": identity,
    }


def _write_jsonl_gzip(path: Path, records: Sequence[Mapping[str, Any]]) -> None:
    with path.open("wb") as output:
        with gzip.GzipFile(filename="", mode="wb", fileobj=output, mtime=0) as compressed:
            for record in records:
                compressed.write((json.dumps(
                    record, sort_keys=True, separators=(",", ":"),
                ) + "\n").encode("utf-8"))


def _support_symbol(symbol: str) -> bool:
    return symbol.startswith(("_Unwind_", "__aeabi_", "__gnu_"))

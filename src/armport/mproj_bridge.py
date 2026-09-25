"""Fail-closed adapter for Mproj MX64/v15 persistent translation caches."""

from __future__ import annotations

import os
import platform
import struct
import subprocess
import tempfile
import zlib
from dataclasses import dataclass, replace
from pathlib import Path
from typing import Any

from .errors import InputError
from .io import sha256_file, stable_digest, write_json
from .translation_engine import (
    EngineRequest,
    EngineResult,
    TranslationEngine,
    address_profile_decline_result,
    instruction_identity,
)

MPROJ_MAGIC = b"MX64"
MPROJ_FORMAT_VERSION = 15
MPROJ_HEADER_SIZE = 216
MPROJ_PARSER_VERSION = "mx64-v15-observed-7"
MPROJ_ENGINE_VERSION = "cache-bridge-v7"
MPROJ_GUEST_ISA_STATE_SCHEMA_VERSION = 1

_FRAGMENT_SIZE = 16
_FUTURE_SIZE = 12
_VM_REGION_SIZE = 48
_MAX_COUNT = 10_000_000
_PURE_LEAF_MNEMONICS = {
    "add",
    "adds",
    "and",
    "ands",
    "asr",
    "bic",
    "clrex",
    "cmp",
    "cinc",
    "cinv",
    "cneg",
    "csel",
    "csinc",
    "csinv",
    "csneg",
    "cset",
    "dmb",
    "dsb",
    "eor",
    "extr",
    "isb",
    "ldar",
    "ldarb",
    "ldarh",
    "ldaxr",
    "ldr",
    "ldrb",
    "ldrh",
    "ldrsb",
    "ldrsh",
    "ldrsw",
    "ldxr",
    "lsl",
    "lsr",
    "mov",
    "movk",
    "movn",
    "movz",
    "mul",
    "mvn",
    "neg",
    "nop",
    "orr",
    "rev",
    "rev16",
    "rev32",
    "ror",
    "sdiv",
    "stlr",
    "stlrb",
    "stlrh",
    "stlxr",
    "str",
    "strb",
    "strh",
    "stxr",
    "sub",
    "subs",
    "sxtb",
    "sxth",
    "sxtw",
    "tst",
    "udiv",
    "uxtb",
    "uxth",
}
_DIRECT_BRANCH_MNEMONICS = {"b", "bl", "cbz", "cbnz", "tbz", "tbnz"}
_INDIRECT_BRANCH_MNEMONICS = {"br", "blr"}
_RETURN_MNEMONICS = {"ret", "eret", "drps"}


class MprojCacheError(InputError):
    """A cache or pretranslator failed an import safety check."""


@dataclass(frozen=True, slots=True)
class MprojFuture:
    guest_id: int
    bindings_index: int
    code_offset_instructions: int

    @property
    def guest_address(self) -> int:
        return self.guest_id & ~1


@dataclass(frozen=True, slots=True)
class MprojFragment:
    guest_id: int
    bindings_index: int
    prefix_len_instructions: int
    code_offset_instructions: int
    metadata_offset: int
    metadata_owner_index: int | None = None
    metadata_start: int | None = None
    metadata_end: int | None = None
    metadata: bytes = b""
    code: bytes = b""
    raw_descriptor: int = 0
    metadata_initial_state_code: int = 0
    metadata_initial_aux: int = 0

    @property
    def guest_address(self) -> int:
        return self.guest_id & ~1

    @property
    def source_isa(self) -> str:
        return "thumb" if self.guest_id & 1 else "arm"


@dataclass(frozen=True, slots=True)
class MprojBindingProfile:
    """One observed 48-byte register-binding state record.

    The internal bit layout is deliberately retained as opaque data until it
    can be proved from paired caches.  Its table identity and index bounds are
    nevertheless exact: every fragment and Future references this table.
    """

    raw: bytes


@dataclass(frozen=True, slots=True)
class MprojCache:
    path: Path
    sha256: str
    size: int
    signature_version: int
    source_inode: int
    source_device: int
    source_mtime_seconds: int
    source_mtime_nanoseconds: int
    source_size: int
    source_mapping_base: int
    source_mapping_size: int
    recorded_source_path: str
    fragment_hash_slots: tuple[int, ...]
    fragments: tuple[MprojFragment, ...]
    futures: tuple[MprojFuture, ...]
    binding_profiles: tuple[MprojBindingProfile, ...]
    metadata_size: int
    code_offset: int
    code_size: int
    code_image_size: int
    code: bytes
    code_image: bytes
    source_signature_kind: str
    source_signature_offset: int
    source_signature_size: int
    source_crc32: int | None
    source_build_id: str
    producer_build_id: str


def build_mproj_guest_isa_state_evidence(
    *, cache: MprojCache, source_path: Path
) -> dict[str, Any]:
    """Publish exact indexed-fragment guest-PC state without seeding code.

    A Mproj fragment ID carries the guest ARM/Thumb bit, but it does not prove
    that the guest PC is a function or instruction boundary.  This contract
    therefore maps only the currently indexed fragment records into exact
    executable ELF section offsets.  Extraction may use one of these records
    only when an independently discovered candidate already names that same
    boundary.
    """

    resolved_source = source_path.resolve()
    _validate_cache_source_identity(cache, resolved_source)
    source_sha256 = sha256_file(resolved_source)
    try:
        from elftools.elf.elffile import ELFFile
    except ImportError as error:  # pragma: no cover - package dependency
        raise MprojCacheError(
            "pyelftools is required for Mproj guest-PC state evidence"
        ) from error

    with resolved_source.open("rb") as handle:
        elf = ELFFile(handle)
        if (
            elf.elfclass != 32
            or elf.header["e_machine"] != "EM_ARM"
            or not elf.little_endian
        ):
            raise MprojCacheError(
                "MPROJ_SOURCE_ELF: guest-PC state source is not little-endian ELF32 ARM"
            )
        bias = cache.source_mapping_base if elf.header["e_type"] == "ET_DYN" else 0
        executable_sections = [
            (
                index,
                section.name,
                bias + int(section["sh_addr"]),
                bias + int(section["sh_addr"]) + int(section["sh_size"]),
                int(section["sh_size"]),
            )
            for index, section in enumerate(elf.iter_sections())
            if int(section["sh_flags"]) & 0x4 and int(section["sh_size"])
        ]

    indexed_fragments = sorted(
        {value for value in cache.fragment_hash_slots if value != 0xFFFF_FFFF}
    )
    grouped: dict[tuple[int, int], list[tuple[int, MprojFragment]]] = {}
    rejected: list[dict[str, Any]] = []
    for ordinal in indexed_fragments:
        fragment = cache.fragments[ordinal]
        matches = [
            item
            for item in executable_sections
            if item[2] <= fragment.guest_address < item[3]
        ]
        if len(matches) != 1:
            rejected.append(
                {
                    "fragment_index": ordinal,
                    "guest_id": f"0x{fragment.guest_id:x}",
                    "reason_code": (
                        "MPROJ_GUEST_PC_EXECUTABLE_SECTION_AMBIGUOUS"
                        if matches
                        else "MPROJ_GUEST_PC_OUTSIDE_EXECUTABLE_SECTION"
                    ),
                }
            )
            continue
        section_index, section_name, section_start, _, section_size = matches[0]
        section_offset = fragment.guest_address - section_start
        alignment = 2 if fragment.source_isa == "thumb" else 4
        if section_offset < 0 or section_offset >= section_size or section_offset % alignment:
            rejected.append(
                {
                    "fragment_index": ordinal,
                    "guest_id": f"0x{fragment.guest_id:x}",
                    "section_index": section_index,
                    "section": section_name,
                    "section_offset": section_offset,
                    "mode": fragment.source_isa,
                    "reason_code": "MPROJ_GUEST_PC_ISA_ALIGNMENT_MISMATCH",
                }
            )
            continue
        grouped.setdefault((section_index, section_offset), []).append(
            (ordinal, fragment)
        )

    entries: list[dict[str, Any]] = []
    for (section_index, section_offset), records in sorted(grouped.items()):
        modes = sorted({fragment.source_isa for _, fragment in records})
        section_name = next(
            item[1] for item in executable_sections if item[0] == section_index
        )
        if len(modes) != 1:
            rejected.append(
                {
                    "section_index": section_index,
                    "section": section_name,
                    "section_offset": section_offset,
                    "guest_ids": sorted(
                        f"0x{fragment.guest_id:x}" for _, fragment in records
                    ),
                    "fragment_indices": sorted(ordinal for ordinal, _ in records),
                    "modes": modes,
                    "reason_code": "MPROJ_GUEST_PC_ISA_STATE_CONFLICT",
                }
            )
            continue
        body = {
            "method": "hash_bound_mproj_guest_pc_v1",
            "section_index": section_index,
            "section": section_name,
            "section_offset": section_offset,
            "mode": modes[0],
            "guest_ids": sorted(
                f"0x{fragment.guest_id:x}" for _, fragment in records
            ),
            "fragment_indices": sorted(ordinal for ordinal, _ in records),
            "bindings_indices": sorted(
                {fragment.bindings_index for _, fragment in records}
            ),
            "cache_sha256": cache.sha256,
            "source_sha256": source_sha256,
            "boundary_contract": "existing_exact_extraction_entry_required",
            "futures_are_not_state_evidence": True,
        }
        entries.append({**body, "entry_digest": stable_digest(body)})

    admitted_fragment_indices = sorted(
        fragment_index
        for entry in entries
        for fragment_index in entry["fragment_indices"]
    )
    rejected_fragment_indices = sorted(
        fragment_index
        for entry in rejected
        for fragment_index in (
            entry.get("fragment_indices", [entry.get("fragment_index")])
        )
        if fragment_index is not None
    )
    accounted_fragment_indices = sorted(
        [*admitted_fragment_indices, *rejected_fragment_indices]
    )
    if (
        len(accounted_fragment_indices) != len(set(accounted_fragment_indices))
        or accounted_fragment_indices != indexed_fragments
    ):
        raise MprojCacheError(
            "MPROJ_GUEST_PC_ISA_ACCOUNTING: active fragments are not fully reconciled"
        )

    shared_code_starts = _shared_fragment_code_starts(cache)

    body = {
        "schema_version": MPROJ_GUEST_ISA_STATE_SCHEMA_VERSION,
        "method": "hash_bound_mproj_guest_pc_isa_state_v1",
        "status": "validated",
        "source": {
            "path": str(resolved_source),
            "sha256": source_sha256,
            "size": resolved_source.stat().st_size,
            "build_id": _elf_build_id(resolved_source),
            "mapping_bias": bias,
        },
        "cache": {
            "path": str(cache.path),
            "sha256": cache.sha256,
            "format_version": MPROJ_FORMAT_VERSION,
            "parser_version": MPROJ_PARSER_VERSION,
            "producer_build_id": cache.producer_build_id,
            "source_signature_kind": cache.source_signature_kind,
            "fragment_records": len(cache.fragments),
            "indexed_fragments": len(indexed_fragments),
            "superseded_fragments_excluded": (
                len(cache.fragments) - len(indexed_fragments)
            ),
            "futures_excluded": len(cache.futures),
            "shared_fragment_code_starts": len(shared_code_starts),
        },
        "coverage": {
            "active_fragment_records": len(indexed_fragments),
            "admitted_state_fragment_records": len(admitted_fragment_indices),
            "rejected_state_fragment_records": len(rejected_fragment_indices),
            "accounted_fragment_records": len(accounted_fragment_indices),
            "state_entries": len(entries),
            "rejected_state_entries": len(rejected),
            "active_fragment_indices_digest": stable_digest(indexed_fragments),
            "accounted_fragment_indices_digest": stable_digest(
                accounted_fragment_indices
            ),
            "all_active_fragments_accounted": True,
            "futures_excluded_by_policy": len(cache.futures),
        },
        "entries": entries,
        "rejected_entries": sorted(
            rejected,
            key=lambda item: (
                int(item.get("section_index", -1)),
                int(item.get("section_offset", -1)),
                int(item.get("fragment_index", -1)),
                str(item.get("reason_code", "")),
            ),
        ),
        "policy": {
            "seeds_function_boundaries": False,
            "requires_existing_exact_entry": True,
            "successful_source_decode_is_not_state_evidence": True,
            "cache_aarch64_code_is_not_state_evidence": True,
            "futures_are_not_state_evidence": True,
        },
    }
    return {**body, "evidence_id": stable_digest(body)}


def parse_mproj_cache(path: Path) -> MprojCache:
    """Parse the observed v15 format using checked offsets and counts."""

    resolved = path.resolve()
    if not resolved.is_file():
        raise MprojCacheError(f"Mproj cache does not exist: {path}")
    data = resolved.read_bytes()
    if len(data) < MPROJ_HEADER_SIZE:
        raise MprojCacheError("MPROJ_TRUNCATED_HEADER: cache is shorter than 216 bytes")
    if data[:4] != MPROJ_MAGIC:
        raise MprojCacheError("MPROJ_BAD_MAGIC: expected MX64")
    if _u32(data, 4) != MPROJ_FORMAT_VERSION:
        raise MprojCacheError("MPROJ_BAD_VERSION: only MX64 version 15 is supported")

    signature_version = _u32(data, 8)
    if signature_version not in {1, 2, 3}:
        raise MprojCacheError("MPROJ_BAD_SIGNATURE_VERSION: unsupported identity block")
    source_inode = _u64(data, 0x10)
    source_device = _u64(data, 0x18)
    source_mtime_seconds = _u64(data, 0x30)
    source_mtime_nanoseconds = _u64(data, 0x38)
    source_size = _u64(data, 0x40)
    path_offset, path_size = _pair(data, 0x48)
    fragment_hash_offset, fragment_hash_count = _pair(data, 0x60)
    fragments_offset, fragments_count = _pair(data, 0x68)
    futures_offset, futures_count = _pair(data, 0x70)
    binding_profiles_offset, binding_profiles_count = _pair(data, 0x78)
    metadata_offset, metadata_size = _pair(data, 0x80)
    code_offset, code_size = _pair(data, 0x88)
    code_image_size = _u32(data, 0x90)
    source_signature_type = _u32(data, 0x98)
    source_signature_offset = _u32(data, 0x9C)
    source_signature_size = _u32(data, 0xA0)
    source_mapping_base = _u64(data, 0x50)
    source_mapping_size = _u64(data, 0x58)

    for name, count in (
        ("fragment hash slots", fragment_hash_count),
        ("fragments", fragments_count),
        ("futures", futures_count),
        ("binding profiles", binding_profiles_count),
    ):
        if count > _MAX_COUNT:
            raise MprojCacheError(f"MPROJ_COUNT_OVERFLOW: unreasonable {name} count")
    if not fragments_count:
        raise MprojCacheError("MPROJ_EMPTY_CACHE: cache has no fragments")
    # This is a tagged source-signature union, not always a build-ID length.
    # Type 1 stores a build ID in the 32-byte 0xa4..0xc4 slot.  Type 2 stores
    # CRC-32 for a bounded source range: offset at 0x9c, byte count at 0xa0,
    # checksum at 0xa4.  Older observed fixtures use an empty type 0 record.
    if source_signature_type == 1:
        if not 0 < source_signature_size <= 32:
            raise MprojCacheError(
                "MPROJ_BAD_BUILD_ID: source build ID exceeds header slot"
            )
        source_signature_kind = "gnu_build_id"
        source_build_id = data[0xA4:0xA4 + source_signature_size].hex()
        source_crc32 = None
    elif source_signature_type == 2:
        if (
            not 0 < source_signature_size <= 2048
            or source_signature_offset > source_size
            or source_signature_size > source_size - source_signature_offset
        ):
            raise MprojCacheError(
                "MPROJ_BAD_SOURCE_CRC: source CRC range is invalid"
            )
        source_signature_kind = "bounded_crc32"
        source_build_id = ""
        source_crc32 = _u32(data, 0xA4)
    elif source_signature_type == 0 and source_signature_size == 0:
        source_signature_kind = "filesystem_identity"
        source_build_id = ""
        source_crc32 = None
    else:
        raise MprojCacheError(
            "MPROJ_BAD_SOURCE_SIGNATURE: unsupported source signature record"
        )
    if source_mtime_nanoseconds >= 1_000_000_000:
        raise MprojCacheError("MPROJ_BAD_SOURCE_TIME: nanoseconds are out of range")

    path_end = _checked_range("source path", path_offset, path_size, len(data))
    fragment_hash_end = _checked_range(
        "fragment hash slots",
        fragment_hash_offset,
        fragment_hash_count,
        len(data),
        scale=4,
    )
    fragments_end = _checked_range(
        "fragments", fragments_offset, fragments_count, len(data), scale=_FRAGMENT_SIZE
    )
    futures_end = _checked_range(
        "futures", futures_offset, futures_count, len(data), scale=_FUTURE_SIZE
    )
    binding_profiles_end = _checked_range(
        "binding profiles",
        binding_profiles_offset,
        binding_profiles_count,
        len(data),
        scale=_VM_REGION_SIZE,
    )
    metadata_end = _checked_range("metadata", metadata_offset, metadata_size, len(data))
    code_end = _checked_range("code image", code_offset, code_image_size, len(data))

    ordered = (
        ("header", MPROJ_HEADER_SIZE),
        ("source path", path_offset),
        ("fragment hash slots", fragment_hash_offset),
        ("fragments", fragments_offset),
        ("futures", futures_offset),
        ("binding profiles", binding_profiles_offset),
        ("metadata", metadata_offset),
        ("code", code_offset),
    )
    if list(ordered) != sorted(ordered, key=lambda item: item[1]):
        raise MprojCacheError("MPROJ_SECTION_ORDER: cache sections are reordered")
    for earlier, later, earlier_end in (
        ("source path", "fragment hash slots", path_end),
        ("fragment hash slots", "fragments", fragment_hash_end),
        ("fragments", "futures", fragments_end),
        ("futures", "binding profiles", futures_end),
        ("binding profiles", "metadata", binding_profiles_end),
        ("metadata", "code", metadata_end),
    ):
        later_offset = dict(ordered)[later]
        if earlier_end > later_offset:
            raise MprojCacheError(
                f"MPROJ_SECTION_OVERLAP: {earlier} overlaps {later}"
            )
    if code_offset % 4096:
        raise MprojCacheError("MPROJ_CODE_ALIGNMENT: code image is not page-aligned")
    if code_size % 4 or code_image_size % 4:
        raise MprojCacheError(
            "MPROJ_CODE_ALIGNMENT: AArch64 code extents are not instruction-aligned"
        )
    if code_size > code_image_size:
        raise MprojCacheError("MPROJ_CODE_BOUNDS: executable code exceeds its image")
    if code_end != len(data):
        raise MprojCacheError("MPROJ_TRAILING_DATA: code image does not end at EOF")

    raw_path = data[path_offset:path_end]
    if not raw_path or b"\0" in raw_path:
        raise MprojCacheError("MPROJ_BAD_SOURCE_PATH: source path contains NUL data")
    try:
        recorded_source_path = raw_path.decode("utf-8")
    except UnicodeDecodeError as error:
        raise MprojCacheError("MPROJ_BAD_SOURCE_PATH: source path is not UTF-8") from error

    fragment_hash_slots = tuple(
        _u32(data, fragment_hash_offset + ordinal * 4)
        for ordinal in range(fragment_hash_count)
    )
    occupied_hash_slots = [
        value for value in fragment_hash_slots if value != 0xFFFF_FFFF
    ]
    if (
        not fragment_hash_count
        or fragment_hash_count & (fragment_hash_count - 1)
        or len(set(occupied_hash_slots)) != len(occupied_hash_slots)
        or any(value >= fragments_count for value in occupied_hash_slots)
    ):
        raise MprojCacheError(
            "MPROJ_FRAGMENT_HASH: hash slots are not unique valid fragment indices"
        )
    fragments: list[MprojFragment] = []
    for ordinal in range(fragments_count):
        offset = fragments_offset + ordinal * _FRAGMENT_SIZE
        guest_id, bindings_index, descriptor, fragment_metadata = struct.unpack_from(
            "<IIII", data, offset
        )
        fragments.append(
            MprojFragment(
                guest_id=guest_id,
                bindings_index=bindings_index,
                prefix_len_instructions=descriptor >> 24,
                code_offset_instructions=descriptor & 0x00FF_FFFF,
                metadata_offset=fragment_metadata,
                raw_descriptor=descriptor,
                metadata_initial_state_code=(descriptor >> 28) & 0x7,
                metadata_initial_aux=(bindings_index >> 24) & 0xFF,
            )
        )
    # The hash is a lookup index, not an ownership table.  Mproj can retain an
    # older translation for the same (guest PC, binding profile) in the linear
    # fragment array while indexing only the current translation.  Require an
    # indexed representative for every key, but do not require every historical
    # record to appear in the hash permutation.
    indexed_fragment_keys = {
        (fragments[value].guest_id, fragments[value].bindings_index)
        for value in occupied_hash_slots
    }
    indexed_fragment_indices = set(occupied_hash_slots)
    unindexed_fragment_keys = {
        (item.guest_id, item.bindings_index)
        for ordinal, item in enumerate(fragments)
        if ordinal not in indexed_fragment_indices
    }
    if not occupied_hash_slots or not unindexed_fragment_keys <= indexed_fragment_keys:
        raise MprojCacheError(
            "MPROJ_FRAGMENT_HASH: a fragment key has no indexed representative"
        )
    futures_values: list[MprojFuture] = []
    for ordinal in range(futures_count):
        guest_id, bindings_index, descriptor = struct.unpack_from(
            "<III", data, futures_offset + ordinal * 12
        )
        futures_values.append(
            MprojFuture(
                guest_id=guest_id,
                bindings_index=bindings_index,
                code_offset_instructions=descriptor & 0x00FF_FFFF,
            )
        )
    futures = tuple(futures_values)
    binding_profiles = tuple(
        MprojBindingProfile(
            data[
                binding_profiles_offset + ordinal * _VM_REGION_SIZE:
                binding_profiles_offset + (ordinal + 1) * _VM_REGION_SIZE
            ]
        )
        for ordinal in range(binding_profiles_count)
    )
    if not binding_profiles or any(
        item.bindings_index >= len(binding_profiles) for item in (*fragments, *futures)
    ):
        raise MprojCacheError(
            "MPROJ_BINDING_INDEX: fragment binding does not name a profile"
        )
    for ordinal, item in enumerate(fragments):
        signed_metadata_offset = struct.unpack(
            "<i", struct.pack("<I", item.metadata_offset)
        )[0]
        if metadata_size == 0 and item.metadata_offset == 0xFFFF_FFFF:
            valid_metadata = True
        elif signed_metadata_offset >= 0:
            valid_metadata = signed_metadata_offset < metadata_size
        else:
            valid_metadata = -signed_metadata_offset <= ordinal
        if not valid_metadata:
            raise MprojCacheError(
                "MPROJ_METADATA_OFFSET: fragment metadata is out of range"
            )

    metadata_owner_cache: dict[int, int | None] = {}

    def metadata_owner(ordinal: int, active: frozenset[int] = frozenset()) -> int | None:
        if ordinal in metadata_owner_cache:
            return metadata_owner_cache[ordinal]
        if ordinal in active:
            raise MprojCacheError("MPROJ_METADATA_OFFSET: metadata back-reference cycle")
        item = fragments[ordinal]
        signed_offset = struct.unpack("<i", struct.pack("<I", item.metadata_offset))[0]
        if metadata_size == 0 and item.metadata_offset == 0xFFFF_FFFF:
            owner = None
        elif signed_offset >= 0:
            owner = ordinal
        else:
            owner = metadata_owner(ordinal + signed_offset, active | {ordinal})
        metadata_owner_cache[ordinal] = owner
        return owner

    metadata_starts = sorted(
        {
            item.metadata_offset
            for item in fragments
            if struct.unpack("<i", struct.pack("<I", item.metadata_offset))[0] >= 0
        }
    )
    metadata_limits = {
        start: (
            metadata_starts[position + 1]
            if position + 1 < len(metadata_starts)
            else metadata_size
        )
        for position, start in enumerate(metadata_starts)
    }
    fragments = [
        replace(
            item,
            metadata_owner_index=(owner := metadata_owner(ordinal)),
            metadata_start=(
                fragments[owner].metadata_offset if owner is not None else None
            ),
            metadata_end=(
                metadata_limits[fragments[owner].metadata_offset]
                if owner is not None
                else None
            ),
            metadata=(
                data[
                    metadata_offset + fragments[owner].metadata_offset:
                    metadata_offset + metadata_limits[fragments[owner].metadata_offset]
                ]
                if owner is not None
                else b""
            ),
        )
        for ordinal, item in enumerate(fragments)
    ]

    starts: list[tuple[int, str, int]] = [
        (item.code_offset_instructions * 4, "fragment", ordinal)
        for ordinal, item in enumerate(fragments)
    ] + [
        (item.code_offset_instructions * 4, "future", ordinal)
        for ordinal, item in enumerate(futures)
    ]
    starts_by_offset: dict[int, list[tuple[str, int]]] = {}
    for start, kind, ordinal in starts:
        starts_by_offset.setdefault(start, []).append((kind, ordinal))
    for records in starts_by_offset.values():
        if len(records) > 1 and {kind for kind, _ in records} != {"fragment"}:
            raise MprojCacheError(
                "MPROJ_CODE_OFFSET: duplicate code offset involves a Future"
            )
    for start, kind, _ in starts:
        limit = code_size if kind == "fragment" else code_image_size
        if start >= limit or start % 4:
            raise MprojCacheError(f"MPROJ_CODE_OFFSET: {kind} entry is outside code")
    ordered_starts = sorted(starts_by_offset.items())
    fragment_ends: dict[int, int] = {}
    for position, (start, records) in enumerate(ordered_starts):
        next_start = (
            ordered_starts[position + 1][0]
            if position + 1 < len(ordered_starts)
            else code_size
        )
        end = min(next_start, code_size)
        fragment_records = [ordinal for kind, ordinal in records if kind == "fragment"]
        if not fragment_records:
            continue
        if end <= start:
            raise MprojCacheError("MPROJ_CODE_RANGE: fragment has an empty code range")
        for ordinal in fragment_records:
            fragment_ends[ordinal] = end
    fragments = [
        replace(
            item,
            code=data[
                code_offset + item.code_offset_instructions * 4:
                code_offset + fragment_ends[ordinal]
            ],
        )
        for ordinal, item in enumerate(fragments)
    ]

    return MprojCache(
        path=resolved,
        sha256=sha256_file(resolved),
        size=len(data),
        signature_version=signature_version,
        source_inode=source_inode,
        source_device=source_device,
        source_mtime_seconds=source_mtime_seconds,
        source_mtime_nanoseconds=source_mtime_nanoseconds,
        source_size=source_size,
        source_mapping_base=source_mapping_base,
        source_mapping_size=source_mapping_size,
        recorded_source_path=recorded_source_path,
        fragment_hash_slots=fragment_hash_slots,
        fragments=tuple(fragments),
        futures=futures,
        binding_profiles=binding_profiles,
        metadata_size=metadata_size,
        code_offset=code_offset,
        code_size=code_size,
        code_image_size=code_image_size,
        code=data[code_offset:code_offset + code_size],
        code_image=data[code_offset:code_end],
        source_signature_kind=source_signature_kind,
        source_signature_offset=source_signature_offset,
        source_signature_size=source_signature_size,
        source_crc32=source_crc32,
        source_build_id=source_build_id,
        producer_build_id=data[0xC4:0xD8].hex(),
    )


def _shared_fragment_code_starts(cache: MprojCache) -> dict[int, list[int]]:
    by_start: dict[int, list[int]] = {}
    for ordinal, fragment in enumerate(cache.fragments):
        by_start.setdefault(fragment.code_offset_instructions * 4, []).append(ordinal)
    return {
        start: ordinals
        for start, ordinals in sorted(by_start.items())
        if len(ordinals) > 1
    }


class MprojTranslationEngine(TranslationEngine):
    """Expose only cache bodies proven to be ordinary native functions."""

    name = "mproj"
    version = MPROJ_ENGINE_VERSION
    capabilities = (
        "full_function",
        "focused_cache_evidence",
        "source_pc_attribution",
        "linear_fragment_composition",
        "exclusive_atomic_sequences",
        "approved_native_edge_plans",
        "native_dwarf_cfi",
        "classified_unsupported_full_function",
    )

    def __init__(
        self,
        *,
        cache: MprojCache,
        source_path: Path,
        packets: list[dict[str, Any]],
        producer_execution: dict[str, Any] | None = None,
        target_profile: dict[str, Any] | None = None,
    ) -> None:
        self.cache = cache
        self.source_path = source_path.resolve()
        self.producer_execution = producer_execution
        self.target_profile = target_profile or {}
        self.approved_adapter_shims = dict(
            self.target_profile.get("approved_adapter_shims", {})
        )
        self._validate_source_identity()
        # The source is immutable for the lifetime of this engine.  identity()
        # is called for every function and engine attempt, so hashing a large
        # ELF there turns identity reporting into the dominant translation
        # cost.
        self._source_sha256 = sha256_file(self.source_path)
        self.source_address_map = _source_address_map(self.source_path, cache)
        self.fragment_inspections = _inspect_all_fragments(
            cache, self.source_address_map
        )
        self.cache_entry_boundary_audit = _audit_cache_entry_boundaries(
            cache, self.source_path, packets
        )
        self.functions = self._index_functions(packets)
        self.report = self._build_report()

    def identity(self) -> dict[str, Any]:
        return {
            **super().identity(),
            "parser_version": MPROJ_PARSER_VERSION,
            "cache_sha256": self.cache.sha256,
            "source_sha256": self._source_sha256,
            "target_profile_id": self.target_profile.get("profile_id"),
        }

    def translate(self, request: EngineRequest) -> EngineResult:
        profile_decline = address_profile_decline_result(request, self)
        if profile_decline is not None:
            return profile_decline
        evidence = self.functions.get(str(request.packet["function_id"]))
        public_evidence = (
            {
                key: value
                for key, value in evidence.items()
                if key not in {"assembly_body", "instruction_mappings"}
            }
            if evidence
            else None
        )
        base_metadata = {
            "parser_version": MPROJ_PARSER_VERSION,
            "cache_sha256": self.cache.sha256,
            "producer_build_id": self.cache.producer_build_id,
            "cache_match": public_evidence,
        }
        if request.region.kind != "full_function":
            return EngineResult(
                status="declined",
                diagnostics=["MPROJ_FULL_FUNCTION_ONLY"],
                metadata={**base_metadata, "reason_code": "MPROJ_FULL_FUNCTION_ONLY"},
            )
        if not evidence or evidence["status"] != "native":
            reason = (
                str(evidence.get("reason_code"))
                if evidence
                else "MPROJ_NO_FUNCTION_MATCH"
            )
            return EngineResult(
                status="declined",
                diagnostics=[reason],
                metadata={**base_metadata, "reason_code": reason},
            )
        body = str(evidence["assembly_body"]).rstrip()
        symbol = str(request.packet["symbol"])
        visibility = "" if request.packet.get("exported") else f".hidden {symbol}\n"
        assembly = (
            ".text\n"
            ".p2align 2\n"
            f".global {symbol}\n"
            f"{visibility}"
            f".type {symbol}, %function\n"
            f"{symbol}:\n"
            ".cfi_startproc\n"
            f"{body}\n"
            ".cfi_endproc\n"
            f".size {symbol}, .-{symbol}\n"
        )
        return EngineResult(
            status="translated",
            assembly=assembly,
            analysis={
                "function_kind": str(
                    evidence.get("native_function_kind", "mproj_native_cache_leaf")
                ),
                "argument_roles": {},
                "control_flow_changes": [],
                "layout_facts_used": [],
                "assumptions": (
                    [
                        "approved target adapter signature: "
                        + str(evidence["approved_native_edge_plan"]["signature"])
                    ]
                    if evidence.get("approved_native_edge_plan")
                    else []
                ),
            },
            metadata={
                **base_metadata,
                "assembly_kind": "complete_function",
                "reason_code": evidence["reason_code"],
                "fragment_ids": evidence["fragment_ids"],
                "milestone_l_plan": evidence.get("milestone_l_plan"),
            },
        )

    def evidence(self) -> dict[str, Any]:
        return {
            function_id: {
                key: value
                for key, value in item.items()
                if key != "assembly_body"
            }
            for function_id, item in sorted(self.functions.items())
        }

    def write_report(self, path: Path) -> None:
        write_json(path, self.report)

    def _validate_source_identity(self) -> None:
        _validate_cache_source_identity(self.cache, self.source_path)

    def _index_functions(self, packets: list[dict[str, Any]]) -> dict[str, dict[str, Any]]:
        ranges = _packet_ranges(self.source_path, packets)
        result: dict[str, dict[str, Any]] = {}
        for packet in packets:
            function_id = str(packet["function_id"])
            start, end, expected_id = ranges[function_id]
            fragment_matches = [
                (ordinal, item)
                for ordinal, item in enumerate(self.cache.fragments)
                if start <= item.guest_address < end
            ]
            future_matches = [
                (ordinal, item)
                for ordinal, item in enumerate(self.cache.futures)
                if start <= item.guest_address < end
            ]
            fragments = [item for _, item in fragment_matches]
            futures = [item for _, item in future_matches]
            fragment_inspections = [
                self.fragment_inspections[index] for index, _ in fragment_matches
            ]
            runtime_features = {
                feature
                for inspection in fragment_inspections
                for feature in inspection["runtime_features"]
            }
            if futures:
                runtime_features.add("unresolved_future_edge")
            if any(item.bindings_index != 0 for item in (*fragments, *futures)):
                runtime_features.add("guest_register_bindings")
            instruction_mappings = _source_instruction_mappings(
                cache=self.cache,
                packet=packet,
                function_start=start,
                fragments=fragment_matches,
                futures=future_matches,
            )
            mapped_instruction_count = sum(
                item["status"] == "mapped" for item in instruction_mappings
            )
            source_instruction_count = len(instruction_mappings)
            native_admission_audit = _function_cache_admission_audit(
                fragment_matches,
                fragment_inspections,
                function_start=start,
                function_end=end,
            )
            milestone_l_plan = _milestone_l_edge_case_plan(
                packet,
                fragment_inspections,
            )
            evidence: dict[str, Any] = {
                "status": "reference_only",
                "reason_code": "MPROJ_NO_FUNCTION_MATCH",
                "source_range": {
                    "start": start,
                    "end": end,
                    "source_isa": packet.get("source_isa"),
                },
                "fragment_ids": [f"0x{item.guest_id:x}" for item in fragments],
                "future_ids": [f"0x{item.guest_id:x}" for item in futures],
                "bindings_indices": sorted(
                    {item.bindings_index for item in (*fragments, *futures)}
                ),
                "arm_thumb_states": sorted({item.source_isa for item in fragments}),
                "fragment_code_offsets": [
                    item.code_offset_instructions * 4 for item in fragments
                ],
                "fragment_metadata_offsets": [
                    item.metadata_offset for item in fragments
                ],
                "fragment_metadata_owners": [
                    item.metadata_owner_index for item in fragments
                ],
                "runtime_features": sorted(runtime_features),
                "exit_kinds": sorted(
                    {item["exit_kind"] for item in fragment_inspections}
                ),
                "fragments_fully_decoded": all(
                    item["fully_decoded"] for item in fragment_inspections
                ),
                "cache_sha256": self.cache.sha256,
                "source_instruction_count": source_instruction_count,
                "cache_mapped_instruction_count": mapped_instruction_count,
                "cache_mapping_percent": (
                    round(mapped_instruction_count * 100 / source_instruction_count, 4)
                    if source_instruction_count
                    else 0.0
                ),
                "source_mapping_status": (
                    "mapped"
                    if mapped_instruction_count == source_instruction_count
                    and source_instruction_count
                    else "partial"
                    if mapped_instruction_count
                    else "unmapped"
                ),
                "mapping_kind": "source_pc_span_attribution",
                "semantic_equivalence_inferred": False,
                "instruction_mappings": instruction_mappings,
                "native_admission_audit": native_admission_audit,
                "milestone_l_plan": milestone_l_plan,
            }
            entry_match = next(
                (match for match in fragment_matches if match[1].guest_id == expected_id),
                None,
            )
            if entry_match is None:
                result[function_id] = evidence
                continue
            entry_index, entry = entry_match
            if futures:
                evidence["reason_code"] = "MPROJ_UNRESOLVED_FUTURE"
                result[function_id] = evidence
                continue
            if any(item.bindings_index != 0 for item in fragments):
                evidence["reason_code"] = "MPROJ_PRIVATE_REGISTER_BINDINGS"
                result[function_id] = evidence
                continue
            approved_adapter = self.approved_adapter_shims.get(str(packet["symbol"]))
            if approved_adapter is not None:
                edge_body, edge_plan, edge_errors = _approved_native_edge_plan(
                    packet,
                    fragment_inspections,
                    approved_adapter,
                )
                if edge_errors:
                    evidence["reason_code"] = edge_errors[0]
                    evidence["approved_native_edge_diagnostics"] = edge_errors
                    result[function_id] = evidence
                    continue
                reason_code = str(edge_plan["reason_code"])
                _record_native_edge_admission(milestone_l_plan, edge_plan)
                evidence.update(
                    {
                        "status": "native",
                        "reason_code": reason_code,
                        "assembly_body": edge_body,
                        "code_sha256": stable_digest(edge_body),
                        "paired_source_semantics": "exact_source_edge_plan",
                        "approved_native_edge_plan": edge_plan,
                        "native_function_kind": str(edge_plan["native_function_kind"]),
                        "native_unwind": {
                            "kind": "dwarf_cfi",
                            "emitted_by_engine_wrapper": True,
                        },
                    }
                )
                result[function_id] = evidence
                continue
            if packet.get("has_indirect_control_flow") or packet.get("has_switch"):
                evidence["reason_code"] = "MPROJ_DYNAMIC_CONTROL_FLOW"
                result[function_id] = evidence
                continue
            native_code, composition, composition_errors = _native_fragment_code_plan(
                fragment_matches,
                fragment_inspections,
                entry_fragment_index=entry_index,
                function_start=start,
                function_end=end,
            )
            if composition_errors:
                evidence["reason_code"] = composition_errors[0]
                evidence["fragment_composition_diagnostics"] = composition_errors
                result[function_id] = evidence
                continue
            unresolved_exit_blockers = sorted(
                {
                    str(blocker)
                    for inspection in fragment_inspections
                    for blocker in inspection["exit_audit"]["blockers"]
                    if not (
                        composition["kind"] == "linear_exact_fragment_chain"
                        and blocker == "MPROJ_CROSS_FRAGMENT_EXIT_REQUIRES_NATIVE_PLAN"
                    )
                }
            )
            if unresolved_exit_blockers:
                evidence["reason_code"] = unresolved_exit_blockers[0]
                result[function_id] = evidence
                continue
            fixed_blockers = sorted(
                {
                    str(blocker)
                    for inspection in fragment_inspections
                    for blocker in inspection["fixed_address_audit"]["blockers"]
                }
            )
            if fixed_blockers:
                evidence["reason_code"] = fixed_blockers[0]
                result[function_id] = evidence
                continue
            if any(inspection["stack_models"] for inspection in fragment_inspections):
                evidence["reason_code"] = "MPROJ_STACK_MODEL_REQUIRES_NATIVE_PLAN"
                result[function_id] = evidence
                continue
            body, errors = _portable_leaf_assembly(native_code)
            if errors:
                evidence["reason_code"] = errors[0]
                evidence["portability_diagnostics"] = errors
                result[function_id] = evidence
                continue
            semantic_errors = _paired_leaf_semantics(packet, body)
            if semantic_errors:
                evidence["reason_code"] = semantic_errors[0]
                evidence["paired_semantics_diagnostics"] = semantic_errors
                result[function_id] = evidence
                continue
            exclusive_sequence = _assembly_has_exclusive_sequence(body)
            reason_code = (
                "MPROJ_NATIVE_EXCLUSIVE_SEQUENCE"
                if exclusive_sequence
                else "MPROJ_NATIVE_LINEAR_FRAGMENT_FUNCTION"
                if composition["fragment_count"] > 1
                else "MPROJ_NATIVE_SELF_CONTAINED"
            )
            milestone_l_plan["admission"] = {
                "status": "native",
                "reason_code": reason_code,
                "composition": composition,
                "paired_semantics": "canonical_match",
            }
            if exclusive_sequence:
                milestone_l_plan["categories"]["exclusive_atomic_sequence"].update(
                    {
                        "resolution": "native_aarch64_exclusive_sequence",
                        "reason_code": reason_code,
                    }
                )
                milestone_l_plan["named_results"] = sorted(
                    {
                        reason_code,
                        *(
                            item
                            for item in milestone_l_plan["named_results"]
                            if item != "MPROJ_L_ATOMIC_CANONICAL_PROOF_REQUIRED"
                        ),
                    }
                )
            evidence.update(
                {
                    "status": "native",
                    "reason_code": reason_code,
                    "assembly_body": body,
                    "code_sha256": stable_digest(native_code.hex()),
                    "paired_source_semantics": "canonical_match",
                    "fragment_composition": composition,
                    "native_function_kind": (
                        "mproj_native_exclusive_atomic"
                        if exclusive_sequence
                        else "mproj_native_cache_function"
                    ),
                    "native_unwind": {
                        "kind": "dwarf_cfi",
                        "emitted_by_engine_wrapper": True,
                    },
                }
            )
            result[function_id] = evidence
        return result

    def _build_report(self) -> dict[str, Any]:
        source_instruction_count = sum(
            int(item["source_instruction_count"]) for item in self.functions.values()
        )
        mapped_instruction_count = sum(
            int(item["cache_mapped_instruction_count"])
            for item in self.functions.values()
        )
        admission_audits = [
            item["native_admission_audit"] for item in self.functions.values()
        ]
        return {
            "schema_version": 3,
            "parser_version": MPROJ_PARSER_VERSION,
            "status": (
                "native_fragments_available"
                if any(item["status"] == "native" for item in self.functions.values())
                else "reference_only"
            ),
            "source": {
                "path": str(self.source_path),
                "sha256": sha256_file(self.source_path),
                "size": self.cache.source_size,
                "build_id": _elf_build_id(self.source_path),
            },
            "cache": {
                "path": str(self.cache.path),
                "sha256": self.cache.sha256,
                "size": self.cache.size,
                "magic": MPROJ_MAGIC.decode("ascii"),
                "format_version": MPROJ_FORMAT_VERSION,
                "signature_version": self.cache.signature_version,
                "source_signature": {
                    "kind": self.cache.source_signature_kind,
                    "offset": self.cache.source_signature_offset,
                    "size": self.cache.source_signature_size,
                    "crc32": (
                        f"0x{self.cache.source_crc32:08x}"
                        if self.cache.source_crc32 is not None
                        else None
                    ),
                },
                "recorded_source_path": self.cache.recorded_source_path,
                "fragments": len(self.cache.fragments),
                "futures": len(self.cache.futures),
                "fragment_hash_slots": len(self.cache.fragment_hash_slots),
                "binding_profiles": len(self.cache.binding_profiles),
                "binding_profile_records_are_opaque": True,
                "metadata_bytes": self.cache.metadata_size,
                "code_bytes": self.cache.code_size,
                "disassembly": _inspection_summary(self.fragment_inspections),
                "paired_source_boundary_audit": self.cache_entry_boundary_audit,
            },
            "producer": {
                "build_id": self.cache.producer_build_id,
                "execution": self.producer_execution,
            },
            "target_profile": (
                {
                    "name": self.target_profile.get("name"),
                    "profile_id": self.target_profile.get("profile_id"),
                    "approved_adapter_shims": sorted(self.approved_adapter_shims),
                }
                if self.target_profile
                else None
            ),
            "source_mapping": {
                "basis": "source-PC attribution to independent binding-profile spans",
                "source_instructions": source_instruction_count,
                "cache_mapped_source_instructions": mapped_instruction_count,
                "cache_mapped_source_instruction_percent": (
                    round(mapped_instruction_count * 100 / source_instruction_count, 4)
                    if source_instruction_count
                    else 0.0
                ),
                "futures_are_skipped": True,
                "mapping_is_not_native_acceptance": True,
                "mapping_is_not_instruction_equivalence": True,
                "paired_source_is_corroborating_evidence_not_cache_truth": True,
            },
            "native_admission_audit": {
                "exact_exit_classification_complete": all(
                    bool(item["exact_exit_classification_complete"])
                    for item in admission_audits
                ),
                "fixed_address_classification_complete": all(
                    bool(item["fixed_address_classification_complete"])
                    for item in admission_audits
                ),
                "multi_fragment_functions": sum(
                    bool(item["multi_fragment"]) for item in admission_audits
                ),
                "stack_using_functions": sum(
                    bool(item["stack_using"]) for item in admission_audits
                ),
                "calling_functions": sum(
                    bool(item["calling"]) for item in admission_audits
                ),
                "standalone_admission_ready_functions": sum(
                    bool(item["standalone_admission_ready"])
                    for item in admission_audits
                ),
                "unresolved_multi_fragment_stack_and_call_cases_remain_fail_closed": True,
            },
            "milestone_l": _milestone_l_summary(self.functions),
            "functions": self.evidence(),
        }


def prepare_mproj_bridge(
    *,
    source_path: Path,
    packets: list[dict[str, Any]],
    cache_path: Path | None,
    pretranslator_path: Path | None,
    generated_cache_path: Path,
    report_path: Path,
    target_profile: dict[str, Any] | None = None,
    producer_execution: dict[str, Any] | None = None,
) -> MprojTranslationEngine | None:
    """Load an existing cache or explicitly run one native pretranslator."""

    if cache_path and pretranslator_path:
        raise MprojCacheError(
            "choose either an existing Mproj cache or a pretranslator, not both"
        )
    if not cache_path and not pretranslator_path:
        return None
    execution = producer_execution
    selected_cache = cache_path
    if pretranslator_path:
        if producer_execution is not None:
            raise MprojCacheError(
                "MPROJ_PRETRANSLATOR_EXECUTION: execution evidence was supplied twice"
            )
        execution = run_mproj_pretranslator(
            binary=pretranslator_path,
            source_path=source_path,
            output_path=generated_cache_path,
        )
        selected_cache = generated_cache_path
    assert selected_cache is not None
    engine = MprojTranslationEngine(
        cache=parse_mproj_cache(selected_cache),
        source_path=source_path,
        packets=packets,
        producer_execution=execution,
        target_profile=target_profile,
    )
    engine.write_report(report_path)
    return engine


def run_mproj_pretranslator(
    *, binary: Path, source_path: Path, output_path: Path
) -> dict[str, Any]:
    """Run a host-native pretranslator with a fixed offline command policy."""

    resolved_binary = binary.resolve()
    resolved_source = source_path.resolve()
    resolved_output = output_path.resolve()
    _validate_native_binary(resolved_binary)
    try:
        version_run = subprocess.run(
            [str(resolved_binary), "--version"],
            text=True,
            capture_output=True,
            check=False,
            timeout=10,
        )
    except (OSError, subprocess.TimeoutExpired) as error:
        raise MprojCacheError(f"MPROJ_PRETRANSLATOR_VERSION: {error}") from error
    if version_run.returncode:
        raise MprojCacheError("MPROJ_PRETRANSLATOR_VERSION: --version failed")
    version = (version_run.stdout or version_run.stderr).strip()
    resolved_output.parent.mkdir(parents=True, exist_ok=True)
    descriptor, temporary_name = tempfile.mkstemp(
        prefix=f".{resolved_output.name}.", suffix=".tmp", dir=resolved_output.parent
    )
    os.close(descriptor)
    os.unlink(temporary_name)
    temporary = Path(temporary_name)
    command = [
        str(resolved_binary),
        "-j",
        "1",
        "--input-file-name",
        str(resolved_source),
        "--output-file-name",
        str(temporary),
    ]
    try:
        completed = subprocess.run(
            command,
            text=True,
            capture_output=True,
            check=False,
            timeout=300,
        )
        if completed.returncode:
            detail = (completed.stderr or completed.stdout).strip()
            raise MprojCacheError(
                "MPROJ_PRETRANSLATOR_FAILED: " + (detail or "non-zero exit")
            )
        if not temporary.is_file():
            raise MprojCacheError("MPROJ_PRETRANSLATOR_FAILED: no cache was produced")
        os.replace(temporary, resolved_output)
    finally:
        temporary.unlink(missing_ok=True)
    return {
        "binary": str(resolved_binary),
        "binary_sha256": sha256_file(resolved_binary),
        "reported_version": version,
        "elf_machine": _elf_machine(resolved_binary)[1],
        "command_policy": {
            "mode": "offline_single_input",
            "shell": False,
            "threads": 1,
            "force": False,
            "cross_arch_emulation": False,
            "source": str(resolved_source),
            "output": str(resolved_output),
            "timeout_seconds": 300,
        },
    }


def _packet_ranges(
    source_path: Path, packets: list[dict[str, Any]]
) -> dict[str, tuple[int, int, int]]:
    try:
        from elftools.elf.elffile import ELFFile
    except ImportError as error:  # pragma: no cover - package dependency
        raise MprojCacheError("pyelftools is required for Mproj source matching") from error
    result: dict[str, tuple[int, int, int]] = {}
    with source_path.open("rb") as handle:
        elf = ELFFile(handle)
        if elf.elfclass != 32 or elf.header["e_machine"] != "EM_ARM":
            raise MprojCacheError("MPROJ_SOURCE_ELF: source is not ELF32 ARM")
        for packet in packets:
            boundary = (packet.get("extraction_evidence") or {}).get("boundary") or {}
            try:
                section_index = int(boundary["section_index"])
                section_offset = int(boundary["section_offset"])
                size = int(boundary.get("size", packet["code_size"]))
            except (KeyError, TypeError, ValueError) as error:
                raise MprojCacheError(
                    f"MPROJ_SOURCE_RANGE: {packet.get('function_id')} lacks extraction bounds"
                ) from error
            section = elf.get_section(section_index)
            if section is None or section_offset < 0 or size <= 0:
                raise MprojCacheError("MPROJ_SOURCE_RANGE: invalid function section range")
            if section_offset + size > int(section["sh_size"]):
                raise MprojCacheError("MPROJ_SOURCE_RANGE: function exceeds its ELF section")
            start = int(section["sh_addr"]) + section_offset
            end = start + size
            thumb = str(packet.get("source_isa", "")).startswith("thumb")
            result[str(packet["function_id"])] = (start, end, start | int(thumb))
    return result


def _source_instruction_mappings(
    *,
    cache: MprojCache,
    packet: dict[str, Any],
    function_start: int,
    fragments: list[tuple[int, MprojFragment]],
    futures: list[tuple[int, MprojFuture]],
) -> list[dict[str, Any]]:
    """Map source instructions to the active cache entry without claiming equivalence.

    Mproj entries are source-PC state boundaries, not one-record-per-instruction
    translations.  Binding profiles describe alternate control-flow register
    states, so a marker for one profile must not replace the active span for
    another.  Attribution advances each binding independently and records every
    active fragment candidate.  A Future is never a mapping candidate.  This
    remains location evidence only: native admission is still binding-0-only.
    """

    indexed_fragments = {
        value for value in cache.fragment_hash_slots if value != 0xFFFF_FFFF
    }
    markers: list[
        tuple[int, int, int, str, int, MprojFragment | MprojFuture]
    ] = [
        (item.guest_address, 0, item.bindings_index, "fragment", ordinal, item)
        for ordinal, item in fragments
        if ordinal in indexed_fragments
    ] + [
        # A future wins if corrupt or novel input puts both kinds at one source PC.
        (item.guest_address, 1, item.bindings_index, "future", ordinal, item)
        for ordinal, item in futures
    ]
    markers.sort(key=lambda item: (item[0], item[1], item[2]))
    result: list[dict[str, Any]] = []
    marker_position = 0
    active: dict[
        int, tuple[int, int, int, str, int, MprojFragment | MprojFuture]
    ] = {}
    instructions = sorted(
        packet.get("instructions", []), key=lambda item: int(item.get("offset", 0))
    )
    instruction_starts = {
        function_start + int(item.get("offset", 0)) for item in instructions
    }
    for instruction in instructions:
        source_offset = int(instruction.get("offset", 0))
        source_address = function_start + source_offset
        source_end = source_address + max(int(instruction.get("size", 0)), 1)
        while marker_position < len(markers) and markers[marker_position][0] < source_end:
            marker = markers[marker_position]
            active[marker[2]] = marker
            marker_position += 1
        mapping: dict[str, Any] = {
            "instruction_id": instruction_identity(packet, instruction),
            "source_offset": source_offset,
            "source_size": int(instruction.get("size", 0)),
            "source_mnemonic": str(instruction.get("mnemonic", "")),
            "status": "unmapped",
            "reason_code": "MPROJ_NO_CACHE_ENTRY",
        }
        candidates: list[dict[str, Any]] = []
        future_bindings: list[int] = []
        invalid_bindings: list[int] = []
        for binding, marker in sorted(active.items()):
            _, _, _, kind, ordinal, entry = marker
            if kind == "future":
                future_bindings.append(binding)
                continue
            if entry.guest_address not in instruction_starts:
                invalid_bindings.append(binding)
                continue
            fragment = cache.fragments[ordinal]
            candidates.append(
                {
                    "entry_kind": "fragment",
                    "entry_id": f"0x{entry.guest_id:x}",
                    "fragment_index": ordinal,
                    "bindings_index": binding,
                    "binding_profile_sha256": stable_digest(
                        cache.binding_profiles[binding].raw.hex()
                    ),
                    "cache_code_start": fragment.code_offset_instructions * 4,
                    "cache_code_end": (
                        fragment.code_offset_instructions * 4 + len(fragment.code)
                    ),
                    "metadata_owner_fragment": fragment.metadata_owner_index,
                }
            )
        if candidates:
            primary = next(
                (
                    item
                    for item in candidates
                    if item["bindings_index"] == 0
                ),
                candidates[0],
            )
            mapping.update(primary)
            mapping.update(
                {
                    "status": "mapped",
                    "reason_code": "MPROJ_BINDING_PROFILE_FRAGMENT_SPAN",
                    "cache_candidates": candidates,
                    "mapped_bindings_indices": [
                        item["bindings_index"] for item in candidates
                    ],
                    "future_bindings_skipped": future_bindings,
                    "native_admission_requires_binding_zero": True,
                }
            )
        elif future_bindings:
            mapping.update(
                {
                    "reason_code": "MPROJ_FUTURE_SPAN_SKIPPED",
                    "future_bindings_skipped": future_bindings,
                }
            )
        elif invalid_bindings:
            mapping.update(
                {
                    "reason_code": "MPROJ_FRAGMENT_NOT_SOURCE_BOUNDARY",
                    "invalid_bindings_indices": invalid_bindings,
                }
            )
        result.append(mapping)
    return result


def _audit_cache_entry_boundaries(
    cache: MprojCache, source_path: Path, packets: list[dict[str, Any]]
) -> dict[str, Any]:
    """Corroborate cache PCs against paired source decode boundaries."""

    ranges = _packet_ranges(source_path, packets)
    decoded_ranges = [
        (
            ranges[str(packet["function_id"])][0],
            ranges[str(packet["function_id"])][1],
            str(packet.get("source_isa", "")),
            {
                ranges[str(packet["function_id"])][0] + int(item.get("offset", 0))
                for item in packet.get("instructions", [])
            },
        )
        for packet in packets
    ]
    counts: dict[str, dict[str, int]] = {}
    mismatches: list[dict[str, Any]] = []
    for kind, entries in (
        ("fragment", cache.fragments),
        ("future", cache.futures),
    ):
        kind_counts = {
            "entries": len(entries),
            "on_decoded_instruction_boundary": 0,
            "inside_extracted_function_not_on_boundary": 0,
            "outside_extracted_functions": 0,
            "arm_thumb_state_mismatch": 0,
        }
        for entry in entries:
            matches = [
                item for item in decoded_ranges if item[0] <= entry.guest_address < item[1]
            ]
            if not matches:
                kind_counts["outside_extracted_functions"] += 1
                continue
            if any(entry.guest_address in item[3] for item in matches):
                kind_counts["on_decoded_instruction_boundary"] += 1
            else:
                kind_counts["inside_extracted_function_not_on_boundary"] += 1
                if len(mismatches) < 20:
                    mismatches.append(
                        {
                            "kind": kind,
                            "entry_id": f"0x{entry.guest_id:x}",
                            "reason_code": "MPROJ_ENTRY_NOT_SOURCE_BOUNDARY",
                        }
                    )
            thumb = bool(entry.guest_id & 1)
            if not any(thumb == item[2].startswith("thumb") for item in matches):
                kind_counts["arm_thumb_state_mismatch"] += 1
        counts[kind] = kind_counts
    return {
        "purpose": "address-boundary corroboration against the paired source decode",
        "semantic_equivalence_inferred": False,
        "fragments": counts["fragment"],
        "futures": counts["future"],
        "mismatch_examples": mismatches,
    }


def _source_address_map(source_path: Path, cache: MprojCache) -> dict[str, Any]:
    """Build exact paired-ELF ranges used to classify guest address constants."""

    try:
        from elftools.elf.elffile import ELFFile
        from elftools.elf.sections import SymbolTableSection
    except ImportError as error:  # pragma: no cover - package dependency
        raise MprojCacheError("pyelftools is required for Mproj address audit") from error
    segments: list[dict[str, Any]] = []
    sections: list[dict[str, Any]] = []
    symbols: list[dict[str, Any]] = []
    with source_path.open("rb") as handle:
        elf = ELFFile(handle)
        bias = cache.source_mapping_base if elf.header["e_type"] == "ET_DYN" else 0
        for ordinal, segment in enumerate(elf.iter_segments()):
            if segment["p_type"] != "PT_LOAD" or not int(segment["p_memsz"]):
                continue
            flags = int(segment["p_flags"])
            segments.append(
                {
                    "index": ordinal,
                    "start": bias + int(segment["p_vaddr"]),
                    "end": bias + int(segment["p_vaddr"]) + int(segment["p_memsz"]),
                    "readable": bool(flags & 4),
                    "writable": bool(flags & 2),
                    "executable": bool(flags & 1),
                }
            )
        for ordinal, section in enumerate(elf.iter_sections()):
            flags = int(section["sh_flags"])
            size = int(section["sh_size"])
            if not size or not flags & 2:  # SHF_ALLOC
                continue
            sections.append(
                {
                    "index": ordinal,
                    "name": section.name,
                    "start": bias + int(section["sh_addr"]),
                    "end": bias + int(section["sh_addr"]) + size,
                    "writable": bool(flags & 1),
                    "executable": bool(flags & 4),
                    "tls": bool(flags & 0x400),
                }
            )
        for section in elf.iter_sections():
            if not isinstance(section, SymbolTableSection):
                continue
            for symbol in section.iter_symbols():
                value = int(symbol["st_value"])
                if not value or symbol["st_shndx"] == "SHN_UNDEF":
                    continue
                symbols.append(
                    {
                        "name": symbol.name,
                        "start": bias + value,
                        "end": bias + value + max(int(symbol["st_size"]), 1),
                    }
                )
    return {
        "segments": segments,
        "sections": sections,
        "symbols": symbols,
        "recorded_mapping": {
            "start": cache.source_mapping_base,
            "end": cache.source_mapping_base + cache.source_mapping_size,
        },
    }


def _inspect_all_fragments(
    cache: MprojCache, source_addresses: dict[str, Any]
) -> list[dict[str, Any]]:
    """Classify every cache control edge and address dependency exactly."""

    try:
        import capstone
    except ImportError as error:  # pragma: no cover - package dependency
        raise MprojCacheError("capstone is required for Mproj fragment inspection") from error
    decoder = capstone.Cs(capstone.CS_ARCH_ARM64, capstone.CS_MODE_LITTLE_ENDIAN)
    decoder.detail = True
    decoder.skipdata = False
    fragment_starts = {
        item.code_offset_instructions * 4: ordinal
        for ordinal, item in enumerate(cache.fragments)
    }
    future_starts = {
        item.code_offset_instructions * 4: ordinal
        for ordinal, item in enumerate(cache.futures)
    }
    markers = sorted(
        [
            (offset, "fragment", ordinal)
            for offset, ordinal in fragment_starts.items()
        ]
        + [(offset, "future", ordinal) for offset, ordinal in future_starts.items()]
    )
    marker_ranges = [
        (
            start,
            markers[position + 1][0]
            if position + 1 < len(markers)
            else cache.code_image_size,
            kind,
            ordinal,
        )
        for position, (start, kind, ordinal) in enumerate(markers)
    ]
    inspections: list[dict[str, Any]] = []
    for fragment_ordinal, fragment in enumerate(cache.fragments):
        code_start = fragment.code_offset_instructions * 4
        code_end = code_start + len(fragment.code)
        instructions = list(decoder.disasm(fragment.code, code_start))
        decode_cursor = code_start
        contiguous_decode = True
        for item in instructions:
            if (
                int(item.address) != decode_cursor
                or int(item.address) % 4
                or int(item.size) != 4
            ):
                contiguous_decode = False
                break
            decode_cursor += int(item.size)
        decoded_bytes = decode_cursor - code_start
        instruction_starts = {item.address for item in instructions}
        reachable_addresses = _reachable_instruction_addresses(instructions)
        features: set[str] = set()
        private_registers: set[str] = set()
        stack_models: set[str] = set()
        exit_details: list[dict[str, Any]] = []
        fixed_details: list[dict[str, Any]] = []
        pc_bookkeeping = _binding0_pc_bookkeeping_indices(instructions)

        def classify_target(target: int) -> dict[str, Any]:
            if code_start <= target < code_end:
                return {
                    "target_kind": (
                        "local_instruction"
                        if target in instruction_starts
                        else "local_noninstruction"
                    ),
                    "target_code_offset": target,
                }
            if target in fragment_starts:
                target_ordinal = fragment_starts[target]
                target_fragment = cache.fragments[target_ordinal]
                return {
                    "target_kind": "fragment_entry",
                    "target_code_offset": target,
                    "target_fragment_index": target_ordinal,
                    "target_guest_id": f"0x{target_fragment.guest_id:x}",
                    "target_guest_address": target_fragment.guest_address,
                    "target_bindings_index": target_fragment.bindings_index,
                }
            if target in future_starts:
                target_ordinal = future_starts[target]
                target_future = cache.futures[target_ordinal]
                return {
                    "target_kind": "future_entry",
                    "target_code_offset": target,
                    "target_future_index": target_ordinal,
                    "target_guest_id": f"0x{target_future.guest_id:x}",
                    "target_guest_address": target_future.guest_address,
                    "target_bindings_index": target_future.bindings_index,
                }
            for start, end, kind, ordinal in marker_ranges:
                if not start <= target < end:
                    continue
                entry = (
                    cache.fragments[ordinal]
                    if kind == "fragment"
                    else cache.futures[ordinal]
                )
                return {
                    "target_kind": (
                        "fragment_interior"
                        if kind == "fragment"
                        else "future_runtime_stub"
                    ),
                    "target_code_offset": target,
                    f"target_{kind}_index": ordinal,
                    "target_guest_id": f"0x{entry.guest_id:x}",
                    "target_guest_address": entry.guest_address,
                    "target_bindings_index": entry.bindings_index,
                }
            if 0 <= target < (markers[0][0] if markers else cache.code_size):
                kind = "cache_runtime_prefix"
            elif 0 <= target < cache.code_size:
                kind = "cache_unowned_code"
            elif 0 <= target < cache.code_image_size:
                kind = "cache_padding"
            else:
                kind = "outside_cache"
            return {"target_kind": kind, "target_code_offset": target}

        def add_edge(
            instruction: Any,
            edge_kind: str,
            target: int | None = None,
            *,
            target_kind: str | None = None,
        ) -> None:
            target_data = (
                classify_target(target)
                if target is not None
                else {"target_kind": target_kind or "indirect_unknown"}
            )
            kind = str(target_data["target_kind"])
            blocker = _exit_blocker(edge_kind, kind)
            exit_details.append(
                {
                    "instruction_offset": instruction.address - code_start,
                    "instruction": " ".join(
                        part
                        for part in (instruction.mnemonic, instruction.op_str)
                        if part
                    ),
                    "edge_kind": edge_kind,
                    **target_data,
                    "native_plan_required": blocker is not None,
                    "blocker": blocker,
                }
            )

        for instruction_index, instruction in enumerate(instructions):
            if instruction.address not in reachable_addresses:
                continue
            mnemonic = instruction.mnemonic.lower()
            operands = instruction.op_str.lower()
            registers = _register_tokens(operands)
            for register in registers:
                if register in {"sp", "wsp"}:
                    stack_models.add("native_stack_pointer")
                    continue
                if register in {"x13", "w13"}:
                    stack_models.add("binding0_guest_stack_pointer")
                elif register in {"x29", "w29"}:
                    stack_models.add("mproj_ras_or_frame_state")
                if register in {"xzr", "wzr", "x29", "w29", "x30", "w30"}:
                    continue
                if int(register[1:]) > 8:
                    private_registers.add(register)
            if mnemonic in _INDIRECT_BRANCH_MNEMONICS:
                features.add("indirect_dispatch")
            if mnemonic in {"mrs", "msr"}:
                features.add("private_status_register_state")
            if mnemonic in {"svc", "hvc", "smc", "brk", "hlt"}:
                features.add("supervisor_or_trap")

            direct = _direct_control_target(instruction)
            conditional = mnemonic in {"cbz", "cbnz", "tbz", "tbnz"} or mnemonic.startswith("b.")
            if mnemonic == "bl" and direct is not None:
                add_edge(instruction, "direct_call", direct)
            elif mnemonic == "blr":
                add_edge(instruction, "indirect_call", target_kind="indirect_register")
            elif mnemonic == "br":
                add_edge(instruction, "indirect_branch", target_kind="indirect_register")
            elif mnemonic in _RETURN_MNEMONICS:
                standard = mnemonic == "ret" and instruction.op_str.strip() in {"", "x30"}
                add_edge(
                    instruction,
                    "native_return" if standard else "nonstandard_return",
                    target_kind="native_link_register" if standard else "nonstandard_register",
                )
            elif (mnemonic == "b" or conditional) and direct is not None:
                target_data = classify_target(direct)
                if target_data["target_kind"] != "local_instruction":
                    add_edge(
                        instruction,
                        "conditional_branch" if conditional else "direct_branch",
                        direct,
                    )
                if conditional and instruction.address + instruction.size >= code_end:
                    add_edge(instruction, "conditional_fallthrough", code_end)

            if (
                instruction.address + instruction.size >= code_end
                and mnemonic not in _RETURN_MNEMONICS
                and mnemonic not in _INDIRECT_BRANCH_MNEMONICS
                and mnemonic != "b"
                and not conditional
            ):
                add_edge(instruction, "implicit_fallthrough", code_end)

            code_address = _code_relative_address(instruction)
            if code_address is not None:
                target_data = classify_target(code_address)
                fixed_details.append(
                    {
                        "instruction_offset": instruction.address - code_start,
                        "instruction": " ".join(
                            part
                            for part in (instruction.mnemonic, instruction.op_str)
                            if part
                        ),
                        "address_kind": "cache_relative_address",
                        **target_data,
                        "native_plan_required": True,
                        "blocker": "MPROJ_CACHE_ADDRESS_RELOCATION_REQUIRED",
                    }
                )
                features.add("cache_relative_addressing")

            pc_target = _guest_pc_derived_address(
                fragment, instructions, instruction_index
            )
            if pc_target is not None:
                guest_target = _classify_guest_address(pc_target, source_addresses)
                fixed_details.append(
                    {
                        "instruction_offset": instruction.address - code_start,
                        "instruction": " ".join(
                            part
                            for part in (instruction.mnemonic, instruction.op_str)
                            if part
                        ),
                        "address_kind": "guest_pc_reconstruction",
                        "target_guest_address": pc_target,
                        **guest_target,
                        "native_plan_required": instruction_index not in pc_bookkeeping,
                        "blocker": (
                            None
                            if instruction_index in pc_bookkeeping
                            else "MPROJ_GUEST_PC_ADDRESS_PLAN_REQUIRED"
                        ),
                        "normalization": (
                            "binding0_entry_pc_bookkeeping"
                            if instruction_index in pc_bookkeeping
                            else None
                        ),
                    }
                )

        for materialized in _materialized_address_candidates(
            instructions,
            excluded=(
                pc_bookkeeping
                | frozenset(
                    index
                    for index, item in enumerate(instructions)
                    if item.address not in reachable_addresses
                )
            ),
        ):
            guest_target = _classify_guest_address(
                int(materialized["target_guest_address"]), source_addresses
            )
            if guest_target["target_kind"] == "unmapped_32bit_constant":
                continue
            fixed_details.append(
                {
                    **materialized,
                    **guest_target,
                    "native_plan_required": True,
                    "blocker": "MPROJ_FIXED_GUEST_ADDRESS_RELOCATION_REQUIRED",
                }
            )
            features.add("fixed_guest_address_candidate")

        if private_registers:
            features.add("private_register_convention")
        if stack_models:
            features.add("stack_or_ras_state")
        if not instructions or not reachable_addresses:
            exit_kind = "undecodable"
        elif exit_details and all(
            item["edge_kind"] == "native_return" for item in exit_details
        ):
            exit_kind = "native_return"
        elif any(
            item["edge_kind"] in {"indirect_branch", "indirect_call"}
            for item in exit_details
        ):
            exit_kind = "indirect_branch"
        elif any(item["edge_kind"] == "direct_call" for item in exit_details):
            exit_kind = "direct_call"
        elif any(
            item["edge_kind"] in {"direct_branch", "conditional_branch"}
            for item in exit_details
        ):
            exit_kind = "direct_branch"
        else:
            exit_kind = "fallthrough_or_shared_tail"
        exit_blockers = sorted(
            {
                str(item["blocker"])
                for item in exit_details
                if item.get("blocker")
            }
        )
        fixed_blockers = sorted(
            {
                str(item["blocker"])
                for item in fixed_details
                if item.get("blocker")
            }
        )
        fully_decoded = (
            bool(instructions)
            and contiguous_decode
            and decoded_bytes == len(fragment.code)
        )
        if not fully_decoded:
            exit_blockers.append("MPROJ_UNDECODABLE_AARCH64")
            fixed_blockers.append("MPROJ_UNDECODABLE_AARCH64")
        inspections.append(
            {
                "fragment_index": fragment_ordinal,
                "guest_id": f"0x{fragment.guest_id:x}",
                "guest_address": fragment.guest_address,
                "bindings_index": fragment.bindings_index,
                "fully_decoded": fully_decoded,
                "instruction_count": len(instructions),
                "reachable_instruction_count": len(reachable_addresses),
                "decoded_bytes": decoded_bytes,
                "code_bytes": len(fragment.code),
                "code_start": code_start,
                "code_end": code_end,
                "decoder_contract": {
                    "schema_version": 1,
                    "backend": "capstone",
                    "architecture": "aarch64",
                    "isa_state": "a64",
                    "endianness": "little",
                    "starting_address": code_start,
                    "required_entry_alignment": 4,
                    "code_evidence": "validated_mproj_fragment_descriptor",
                    "skipdata": False,
                    "linear_decode_is_not_reachability": True,
                },
                "private_registers": sorted(private_registers),
                "stack_models": sorted(stack_models),
                "runtime_features": sorted(features),
                "exit_kind": exit_kind,
                "exit_audit": {
                    "exact": fully_decoded,
                    "edges": exit_details,
                    "classifications": sorted(
                        {str(item["target_kind"]) for item in exit_details}
                    ),
                    "blockers": exit_blockers,
                    "standalone_native_safe": not exit_blockers,
                },
                "fixed_address_audit": {
                    "exact": fully_decoded,
                    "addresses": fixed_details,
                    "classifications": sorted(
                        {str(item["target_kind"]) for item in fixed_details}
                    ),
                    "blockers": fixed_blockers,
                    "standalone_native_safe": not fixed_blockers,
                },
            }
        )
    return inspections


def _reachable_instruction_addresses(instructions: list[Any]) -> frozenset[int]:
    """Return the exact local CFG reachable from the fragment entry."""

    if not instructions:
        return frozenset()
    by_address = {item.address: item for item in instructions}
    pending = [instructions[0].address]
    reachable: set[int] = set()
    while pending:
        address = pending.pop()
        if address in reachable or address not in by_address:
            continue
        reachable.add(address)
        instruction = by_address[address]
        mnemonic = instruction.mnemonic.lower()
        next_address = instruction.address + instruction.size
        direct = _direct_control_target(instruction)
        conditional = mnemonic in {"cbz", "cbnz", "tbz", "tbnz"} or mnemonic.startswith("b.")
        if mnemonic in _RETURN_MNEMONICS or mnemonic in _INDIRECT_BRANCH_MNEMONICS:
            continue
        if mnemonic == "b":
            if direct in by_address:
                pending.append(int(direct))
            continue
        if conditional and direct in by_address:
            pending.append(int(direct))
        if mnemonic == "bl" and direct in by_address:
            pending.append(int(direct))
        if next_address in by_address:
            pending.append(next_address)
    return frozenset(reachable)


def _reachable_normalized_instruction_addresses(
    instructions: list[Any],
) -> frozenset[int]:
    """Reachability for a sequence after removable VM bookkeeping made gaps."""

    if not instructions:
        return frozenset()
    by_address = {item.address: item for item in instructions}
    fallthrough = {
        item.address: instructions[index + 1].address
        for index, item in enumerate(instructions[:-1])
    }
    pending = [instructions[0].address]
    reachable: set[int] = set()
    while pending:
        address = pending.pop()
        if address in reachable or address not in by_address:
            continue
        reachable.add(address)
        instruction = by_address[address]
        mnemonic = instruction.mnemonic.lower()
        direct = _direct_control_target(instruction)
        conditional = mnemonic in {"cbz", "cbnz", "tbz", "tbnz"} or mnemonic.startswith("b.")
        if mnemonic in _RETURN_MNEMONICS or mnemonic in _INDIRECT_BRANCH_MNEMONICS:
            continue
        if mnemonic == "b":
            if direct in by_address:
                pending.append(int(direct))
            continue
        if conditional and direct in by_address:
            pending.append(int(direct))
        if mnemonic == "bl" and direct in by_address:
            pending.append(int(direct))
        if address in fallthrough:
            pending.append(fallthrough[address])
    return frozenset(reachable)


def _exit_blocker(edge_kind: str, target_kind: str) -> str | None:
    if edge_kind == "native_return" and target_kind == "native_link_register":
        return None
    if edge_kind in {"direct_call", "indirect_call"}:
        return "MPROJ_CALL_REQUIRES_NATIVE_PLAN"
    if edge_kind == "indirect_branch":
        return "MPROJ_INDIRECT_EXIT_REQUIRES_NATIVE_PLAN"
    if edge_kind == "nonstandard_return":
        return "MPROJ_NONSTANDARD_RETURN_STATE"
    if target_kind == "local_instruction":
        return None
    if target_kind == "local_noninstruction":
        return "MPROJ_EXIT_NOT_INSTRUCTION_BOUNDARY"
    if target_kind in {"fragment_entry", "fragment_interior"}:
        return "MPROJ_CROSS_FRAGMENT_EXIT_REQUIRES_NATIVE_PLAN"
    if target_kind in {"future_entry", "future_runtime_stub"}:
        return "MPROJ_FUTURE_EXIT_REQUIRES_RUNTIME"
    if target_kind in {
        "cache_runtime_prefix",
        "cache_unowned_code",
        "cache_padding",
    }:
        return "MPROJ_CACHE_RUNTIME_EXIT_REQUIRES_NATIVE_PLAN"
    if target_kind == "outside_cache":
        return "MPROJ_EXIT_OUTSIDE_CACHE"
    return "MPROJ_UNCLASSIFIED_EXIT"


def _direct_control_target(instruction: Any) -> int | None:
    import capstone

    mnemonic = instruction.mnemonic.lower()
    if not (
        mnemonic in _DIRECT_BRANCH_MNEMONICS
        or mnemonic.startswith("b.")
    ):
        return None
    immediates = [
        int(operand.imm)
        for operand in instruction.operands
        if operand.type == capstone.CS_OP_IMM
    ]
    return immediates[-1] if immediates else None


def _code_relative_address(instruction: Any) -> int | None:
    import capstone

    mnemonic = instruction.mnemonic.lower()
    if mnemonic in {"adr", "adrp"}:
        immediates = [
            int(operand.imm)
            for operand in instruction.operands
            if operand.type == capstone.CS_OP_IMM
        ]
        return immediates[-1] if immediates else None
    if not mnemonic.startswith("ldr"):
        return None
    if any(operand.type == capstone.CS_OP_MEM for operand in instruction.operands):
        return None
    immediates = [
        int(operand.imm)
        for operand in instruction.operands
        if operand.type == capstone.CS_OP_IMM
    ]
    return immediates[-1] if immediates else None


def _binding0_pc_bookkeeping_indices(instructions: list[Any]) -> frozenset[int]:
    signatures = [_instruction_signature(item) for item in instructions]
    if signatures and (
        signatures[0][0] in {"add", "sub"}
        and signatures[0][1].startswith("w28,w15,#")
    ):
        indices = {0}
        if len(signatures) > 1 and (
            signatures[1][0] in {"add", "sub"}
            and signatures[1][1].startswith("w28,w28,#")
        ):
            indices.add(1)
        return frozenset(indices)
    if len(signatures) >= 2 and (
        signatures[0][0] == "mov"
        and signatures[0][1].startswith("w28,#")
        and signatures[1] == ("add", "w28,w15,w28")
    ):
        return frozenset({0, 1})
    return frozenset()


def _guest_pc_derived_address(
    fragment: MprojFragment, instructions: list[Any], index: int
) -> int | None:
    import re

    mnemonic, operands = _instruction_signature(instructions[index])
    immediate = re.fullmatch(
        r"w28,w(15|28),#(-?(?:0x[0-9a-f]+|[0-9]+))", operands
    )
    if mnemonic in {"add", "sub"} and immediate:
        base = fragment.guest_address
        if immediate.group(1) == "28" and index:
            previous = _guest_pc_derived_address(fragment, instructions, index - 1)
            if previous is None:
                return None
            base = previous
        delta = int(immediate.group(2), 0)
        return (base + delta if mnemonic == "add" else base - delta) & 0xFFFF_FFFF
    if (
        mnemonic == "add"
        and operands == "w28,w15,w28"
        and index
    ):
        previous_mnemonic, previous_operands = _instruction_signature(
            instructions[index - 1]
        )
        materialized = re.fullmatch(
            r"w28,#(-?(?:0x[0-9a-f]+|[0-9]+))", previous_operands
        )
        if previous_mnemonic == "mov" and materialized:
            return (
                fragment.guest_address + int(materialized.group(1), 0)
            ) & 0xFFFF_FFFF
    return None


def _materialized_address_candidates(
    instructions: list[Any], *, excluded: frozenset[int]
) -> list[dict[str, Any]]:
    import re

    result: list[dict[str, Any]] = []
    position = 0
    while position < len(instructions):
        if position in excluded:
            position += 1
            continue
        mnemonic, operands = _instruction_signature(instructions[position])
        initial = re.fullmatch(
            r"([wx][0-9]+),#(-?(?:0x[0-9a-f]+|[0-9]+))(?:,lsl#(16|32|48))?",
            operands,
        )
        if mnemonic not in {"mov", "movz", "movn"} or initial is None:
            position += 1
            continue
        register = initial.group(1)
        width = 32 if register.startswith("w") else 64
        mask = (1 << width) - 1
        shift = int(initial.group(3) or "0")
        raw_immediate = int(initial.group(2), 0)
        immediate = raw_immediate & 0xFFFF
        value = (
            raw_immediate & mask
            if mnemonic == "mov"
            else immediate << shift
        )
        if mnemonic == "movn":
            value = (~value) & mask
        end = position + 1
        while end < len(instructions) and end not in excluded:
            next_mnemonic, next_operands = _instruction_signature(instructions[end])
            update = re.fullmatch(
                rf"{register},#(0x[0-9a-f]+|[0-9]+)(?:,lsl#(16|32|48))?",
                next_operands,
            )
            if next_mnemonic != "movk" or update is None:
                break
            update_shift = int(update.group(2) or "0")
            update_value = int(update.group(1), 0) & 0xFFFF
            value = (value & ~(0xFFFF << update_shift)) | (
                update_value << update_shift
            )
            end += 1
        value &= mask
        if value <= 0xFFFF_FFFF and value >= 0x100:
            first_address = instructions[0].address if instructions else 0
            result.append(
                {
                    "instruction_offset": instructions[position].address - first_address,
                    "instruction": "; ".join(
                        " ".join(
                            part for part in (item.mnemonic, item.op_str) if part
                        )
                        for item in instructions[position:end]
                    ),
                    "address_kind": "materialized_32bit_constant",
                    "destination_register": register,
                    "target_guest_address": value,
                }
            )
        position = end
    return result


def _classify_guest_address(
    address: int, source_addresses: dict[str, Any]
) -> dict[str, Any]:
    if 0xFFFF_0000 <= address < 0xFFFF_1000:
        return {"target_kind": "arm_kernel_helper_page"}
    if 0x3FF0_0000 <= address <= 0x4000_0000:
        return {"target_kind": "mproj_guest_stack_top"}
    section = next(
        (
            item
            for item in source_addresses["sections"]
            if int(item["start"]) <= address < int(item["end"])
        ),
        None,
    )
    segment = next(
        (
            item
            for item in source_addresses["segments"]
            if int(item["start"]) <= address < int(item["end"])
        ),
        None,
    )
    symbol = next(
        (
            item
            for item in source_addresses["symbols"]
            if int(item["start"]) <= address < int(item["end"])
        ),
        None,
    )
    if section is not None:
        if section["tls"]:
            kind = "guest_elf_tls"
        elif section["executable"]:
            kind = "guest_elf_executable"
        elif section["writable"]:
            kind = "guest_elf_writable_data"
        else:
            kind = "guest_elf_readonly_data"
        result: dict[str, Any] = {
            "target_kind": kind,
            "target_section": section["name"],
        }
    elif segment is not None:
        result = {
            "target_kind": (
                "guest_elf_executable_segment"
                if segment["executable"]
                else "guest_elf_writable_segment"
                if segment["writable"]
                else "guest_elf_readonly_segment"
            ),
            "target_segment_index": segment["index"],
        }
    else:
        mapping = source_addresses["recorded_mapping"]
        result = {
            "target_kind": (
                "guest_source_mapping"
                if int(mapping["start"]) <= address < int(mapping["end"])
                else "unmapped_32bit_constant"
            )
        }
    if symbol is not None:
        result["target_symbol"] = symbol["name"]
        result["target_symbol_offset"] = address - int(symbol["start"])
    return result


def _inspection_summary(inspections: list[dict[str, Any]]) -> dict[str, Any]:
    feature_counts: dict[str, int] = {}
    exit_counts: dict[str, int] = {}
    exit_target_counts: dict[str, int] = {}
    exit_blocker_counts: dict[str, int] = {}
    fixed_target_counts: dict[str, int] = {}
    fixed_blocker_counts: dict[str, int] = {}
    stack_model_counts: dict[str, int] = {}
    exit_examples: list[dict[str, Any]] = []
    fixed_examples: list[dict[str, Any]] = []
    for item in inspections:
        exit_kind = str(item["exit_kind"])
        exit_counts[exit_kind] = exit_counts.get(exit_kind, 0) + 1
        for feature in item["runtime_features"]:
            name = str(feature)
            feature_counts[name] = feature_counts.get(name, 0) + 1
        for model in item["stack_models"]:
            name = str(model)
            stack_model_counts[name] = stack_model_counts.get(name, 0) + 1
        for edge in item["exit_audit"]["edges"]:
            name = str(edge["target_kind"])
            exit_target_counts[name] = exit_target_counts.get(name, 0) + 1
            if edge.get("blocker"):
                blocker = str(edge["blocker"])
                exit_blocker_counts[blocker] = exit_blocker_counts.get(blocker, 0) + 1
                if len(exit_examples) < 20:
                    exit_examples.append(
                        {
                            "fragment_index": item["fragment_index"],
                            "guest_id": item["guest_id"],
                            **edge,
                        }
                    )
        edge_blockers = {
            str(edge["blocker"])
            for edge in item["exit_audit"]["edges"]
            if edge.get("blocker")
        }
        for blocker_value in item["exit_audit"]["blockers"]:
            blocker = str(blocker_value)
            if blocker not in edge_blockers:
                exit_blocker_counts[blocker] = exit_blocker_counts.get(blocker, 0) + 1
        for address in item["fixed_address_audit"]["addresses"]:
            name = str(address["target_kind"])
            fixed_target_counts[name] = fixed_target_counts.get(name, 0) + 1
            if address.get("blocker"):
                blocker = str(address["blocker"])
                fixed_blocker_counts[blocker] = fixed_blocker_counts.get(blocker, 0) + 1
                if len(fixed_examples) < 20:
                    fixed_examples.append(
                        {
                            "fragment_index": item["fragment_index"],
                            "guest_id": item["guest_id"],
                            **address,
                        }
                    )
        address_blockers = {
            str(address["blocker"])
            for address in item["fixed_address_audit"]["addresses"]
            if address.get("blocker")
        }
        for blocker_value in item["fixed_address_audit"]["blockers"]:
            blocker = str(blocker_value)
            if blocker not in address_blockers:
                fixed_blocker_counts[blocker] = fixed_blocker_counts.get(blocker, 0) + 1
    return {
        "fragments_inspected": len(inspections),
        "fragments_fully_decoded": sum(
            bool(item["fully_decoded"]) for item in inspections
        ),
        "runtime_feature_counts": dict(sorted(feature_counts.items())),
        "exit_counts": dict(sorted(exit_counts.items())),
        "stack_model_counts": dict(sorted(stack_model_counts.items())),
        "exact_exit_audit": {
            "complete": all(
                bool(item["exit_audit"]["exact"])
                or "MPROJ_UNDECODABLE_AARCH64" in item["exit_audit"]["blockers"]
                for item in inspections
            ),
            "exact_for_fully_decoded_fragments": True,
            "undecodable_fragments_fail_closed": sum(
                not bool(item["fully_decoded"]) for item in inspections
            ),
            "target_classification_counts": dict(sorted(exit_target_counts.items())),
            "blocker_counts": dict(sorted(exit_blocker_counts.items())),
            "standalone_safe_fragments": sum(
                bool(item["exit_audit"]["standalone_native_safe"])
                for item in inspections
            ),
            "examples": exit_examples,
        },
        "fixed_address_audit": {
            "complete": all(
                bool(item["fixed_address_audit"]["exact"])
                or "MPROJ_UNDECODABLE_AARCH64"
                in item["fixed_address_audit"]["blockers"]
                for item in inspections
            ),
            "exact_for_fully_decoded_fragments": True,
            "undecodable_fragments_fail_closed": sum(
                not bool(item["fully_decoded"]) for item in inspections
            ),
            "target_classification_counts": dict(sorted(fixed_target_counts.items())),
            "blocker_counts": dict(sorted(fixed_blocker_counts.items())),
            "standalone_safe_fragments": sum(
                bool(item["fixed_address_audit"]["standalone_native_safe"])
                for item in inspections
            ),
            "examples": fixed_examples,
        },
    }


def _function_cache_admission_audit(
    fragment_matches: list[tuple[int, MprojFragment]],
    inspections: list[dict[str, Any]],
    *,
    function_start: int,
    function_end: int,
) -> dict[str, Any]:
    """Summarize exact prerequisites without widening native admission."""

    exit_classifications: dict[str, int] = {}
    fixed_classifications: dict[str, int] = {}
    exit_blockers: dict[str, int] = {}
    fixed_blockers: dict[str, int] = {}
    stack_models: dict[str, int] = {}
    call_edges = 0
    examples: list[dict[str, Any]] = []
    for (_, fragment), inspection in zip(fragment_matches, inspections, strict=True):
        for model in inspection["stack_models"]:
            name = str(model)
            stack_models[name] = stack_models.get(name, 0) + 1
        for edge in inspection["exit_audit"]["edges"]:
            classification = str(edge["target_kind"])
            target_guest_address = edge.get("target_guest_address")
            if classification in {"fragment_entry", "fragment_interior"} and isinstance(
                target_guest_address, int
            ):
                scope = (
                    "same_function"
                    if function_start <= target_guest_address < function_end
                    else "other_function"
                )
                classification = f"{scope}_{classification}"
            exit_classifications[classification] = (
                exit_classifications.get(classification, 0) + 1
            )
            if edge["edge_kind"] in {"direct_call", "indirect_call"}:
                call_edges += 1
            if edge.get("blocker"):
                blocker = str(edge["blocker"])
                exit_blockers[blocker] = exit_blockers.get(blocker, 0) + 1
                if len(examples) < 12:
                    examples.append(
                        {
                            "fragment_guest_id": f"0x{fragment.guest_id:x}",
                            "classification": classification,
                            **edge,
                        }
                    )
        represented_exit_blockers = {
            str(edge["blocker"])
            for edge in inspection["exit_audit"]["edges"]
            if edge.get("blocker")
        }
        for blocker_value in inspection["exit_audit"]["blockers"]:
            blocker = str(blocker_value)
            if blocker not in represented_exit_blockers:
                exit_blockers[blocker] = exit_blockers.get(blocker, 0) + 1
        for address in inspection["fixed_address_audit"]["addresses"]:
            classification = str(address["target_kind"])
            fixed_classifications[classification] = (
                fixed_classifications.get(classification, 0) + 1
            )
            if address.get("blocker"):
                blocker = str(address["blocker"])
                fixed_blockers[blocker] = fixed_blockers.get(blocker, 0) + 1
                if len(examples) < 12:
                    examples.append(
                        {
                            "fragment_guest_id": f"0x{fragment.guest_id:x}",
                            **address,
                        }
                    )
        represented_fixed_blockers = {
            str(address["blocker"])
            for address in inspection["fixed_address_audit"]["addresses"]
            if address.get("blocker")
        }
        for blocker_value in inspection["fixed_address_audit"]["blockers"]:
            blocker = str(blocker_value)
            if blocker not in represented_fixed_blockers:
                fixed_blockers[blocker] = fixed_blockers.get(blocker, 0) + 1
    all_blockers = sorted({*exit_blockers, *fixed_blockers})
    multi_fragment = len(fragment_matches) > 1
    stack_using = bool(stack_models)
    calling = bool(call_edges)
    if multi_fragment:
        all_blockers.append("MPROJ_MULTI_FRAGMENT_STATE")
    if stack_using:
        all_blockers.append("MPROJ_STACK_MODEL_REQUIRES_NATIVE_PLAN")
    if calling:
        all_blockers.append("MPROJ_CALL_REQUIRES_NATIVE_PLAN")
    return {
        "exact_exit_classification_complete": all(
            bool(item["exit_audit"]["exact"]) for item in inspections
        ),
        "fixed_address_classification_complete": all(
            bool(item["fixed_address_audit"]["exact"]) for item in inspections
        ),
        "fragment_count": len(fragment_matches),
        "multi_fragment": multi_fragment,
        "stack_using": stack_using,
        "calling": calling,
        "call_edges": call_edges,
        "exit_classification_counts": dict(sorted(exit_classifications.items())),
        "fixed_address_classification_counts": dict(
            sorted(fixed_classifications.items())
        ),
        "stack_model_counts": dict(sorted(stack_models.items())),
        "exit_blocker_counts": dict(sorted(exit_blockers.items())),
        "fixed_address_blocker_counts": dict(sorted(fixed_blockers.items())),
        "standalone_admission_blockers": sorted(set(all_blockers)),
        "standalone_admission_ready": not all_blockers,
        "classification_examples": examples,
        "unresolved_multi_fragment_stack_and_call_cases_remain_fail_closed": True,
    }


def _native_fragment_code_plan(
    fragment_matches: list[tuple[int, MprojFragment]],
    inspections: list[dict[str, Any]],
    *,
    entry_fragment_index: int,
    function_start: int,
    function_end: int,
) -> tuple[bytes, dict[str, Any], list[str]]:
    """Build one exact linear cache body or return named fail-closed evidence.

    Milestone L does not generally make fragment joins safe.  This admits only
    the useful special case where physically adjacent binding-0 fragments form
    a single chain, every intermediate fragment falls through to the exact
    next entry, and the final fragment returns normally.  No interior edge,
    alternate binding, call, stack model, or runtime trampoline is accepted.
    """

    if not fragment_matches:
        return b"", {}, ["MPROJ_NO_FUNCTION_MATCH"]
    paired = list(zip(fragment_matches, inspections, strict=True))
    paired.sort(key=lambda item: item[0][1].code_offset_instructions)
    fragments = [match[1] for match, _ in paired]
    ordered_inspections = [inspection for _, inspection in paired]
    fragment_indices = [match[0] for match, _ in paired]
    if fragment_indices[0] != entry_fragment_index:
        return b"", {}, ["MPROJ_FRAGMENT_ENTRY_NOT_FIRST_IN_NATIVE_CHAIN"]
    if any(item.bindings_index != 0 for item in fragments):
        return b"", {}, ["MPROJ_PRIVATE_REGISTER_BINDINGS"]
    if any(not bool(item["fully_decoded"]) for item in ordered_inspections):
        return b"", {}, ["MPROJ_UNDECODABLE_AARCH64"]

    starts = [item.code_offset_instructions * 4 for item in fragments]
    ends = [start + len(item.code) for start, item in zip(starts, fragments, strict=True)]
    if any(left_end != right_start for left_end, right_start in zip(ends, starts[1:])):
        return b"", {}, ["MPROJ_FRAGMENT_CHAIN_NOT_CONTIGUOUS"]
    if any(
        not function_start <= item.guest_address < function_end for item in fragments
    ):
        return b"", {}, ["MPROJ_FRAGMENT_CHAIN_ESCAPES_FUNCTION"]

    if len(fragments) > 1:
        for position, inspection in enumerate(ordered_inspections[:-1]):
            edges = inspection["exit_audit"]["edges"]
            next_index = fragment_indices[position + 1]
            if len(edges) != 1:
                return b"", {}, ["MPROJ_FRAGMENT_CHAIN_HAS_NONLINEAR_EXIT"]
            edge = edges[0]
            if not (
                edge["edge_kind"] == "implicit_fallthrough"
                and edge["target_kind"] == "fragment_entry"
                and edge.get("target_fragment_index") == next_index
                and edge.get("target_bindings_index") == 0
            ):
                return b"", {}, ["MPROJ_FRAGMENT_CHAIN_HAS_NONLINEAR_EXIT"]
        final_edges = ordered_inspections[-1]["exit_audit"]["edges"]
        if not final_edges or any(
            edge["edge_kind"] != "native_return" for edge in final_edges
        ):
            return b"", {}, ["MPROJ_FRAGMENT_CHAIN_HAS_NONNATIVE_RETURN"]

    kind = (
        "linear_exact_fragment_chain"
        if len(fragments) > 1
        else "single_exact_fragment"
    )
    return (
        b"".join(item.code for item in fragments),
        {
            "kind": kind,
            "fragment_count": len(fragments),
            "fragment_indices": fragment_indices,
            "cache_code_start": starts[0],
            "cache_code_end": ends[-1],
            "all_bindings_index_zero": True,
            "intermediate_edges": (
                "exact_next_fragment_fallthrough" if len(fragments) > 1 else "none"
            ),
        },
        [],
    )


def _approved_native_edge_plan(
    packet: dict[str, Any],
    inspections: list[dict[str, Any]],
    adapter: dict[str, Any],
) -> tuple[str, dict[str, Any], list[str]]:
    """Prove one explicitly approved L/M adapter against exact source facts."""

    import re

    kind = str(adapter.get("kind", ""))
    signature = adapter.get("signature")
    if not isinstance(signature, str) or not signature.strip():
        return "", {}, ["MPROJ_LM_ADAPTER_SIGNATURE_REQUIRED"]
    instructions = list(packet.get("instructions", []))
    mnemonics = [
        str(item.get("mnemonic", "")).lower().replace(".w", "")
        for item in instructions
    ]

    def register_at(instruction: dict[str, Any], position: int) -> str | None:
        operands = list(instruction.get("operands", []))
        if not -len(operands) <= position < len(operands):
            return None
        operand = operands[position]
        if operand.get("type") != "register":
            return None
        return str(operand.get("name", "")).lower()

    def immediate_at(instruction: dict[str, Any], position: int) -> int | None:
        operands = list(instruction.get("operands", []))
        if not -len(operands) <= position < len(operands):
            return None
        operand = operands[position]
        if operand.get("type") != "immediate":
            return None
        return int(operand.get("value", 0))

    def register_number(name: str) -> int | None:
        match = re.fullmatch(r"r([0-7])", name)
        return int(match.group(1)) if match else None

    def target_label_at(instruction: dict[str, Any]) -> str | None:
        operands = list(instruction.get("operands", []))
        if len(operands) != 1 or operands[0].get("type") != "target":
            return None
        return str(operands[0].get("label", "")).split("@", 1)[0]

    base_plan = {
        "kind": kind,
        "signature": signature,
        "approval_source": "target_profile.approved_adapter_shims",
        "source_proof": "exact_decoded_instruction_shape",
        "native_unwind": "dwarf_cfi",
    }
    if kind in {"indirect_tail_call", "indirect_call"}:
        expected = ["bx"] if kind == "indirect_tail_call" else ["blx", "bx"]
        if mnemonics != expected:
            return "", {}, ["MPROJ_LM_INDIRECT_CALL_SHAPE_MISMATCH"]
        source_register = register_at(instructions[0], 0)
        approved_register = str(adapter.get("register", "")).lower()
        number = register_number(source_register or "")
        if (
            number is None
            or source_register != approved_register
            or (kind == "indirect_call" and register_at(instructions[1], 0) != "lr")
        ):
            return "", {}, ["MPROJ_LM_INDIRECT_CALL_REGISTER_MISMATCH"]
        if kind == "indirect_tail_call":
            body = f"    br x{number}\n"
        else:
            body = (
                "    stp x29, x30, [sp, #-16]!\n"
                "    .cfi_def_cfa_offset 16\n"
                "    .cfi_offset x29, -16\n"
                "    .cfi_offset x30, -8\n"
                "    mov x29, sp\n"
                f"    blr x{number}\n"
                "    ldp x29, x30, [sp], #16\n"
                "    .cfi_def_cfa_offset 0\n"
                "    ret\n"
            )
        return body, {
            **base_plan,
            "reason_code": "MPROJ_NATIVE_BOUNDED_INDIRECT_CALL",
            "native_function_kind": "mproj_native_bounded_indirect_call",
            "target_register": f"x{number}",
            "target_set": "one_callback_value_with_approved_signature",
        }, []

    if kind == "jump_table_dispatch":
        tables = list(packet.get("extraction_evidence", {}).get("jump_tables", []))
        targets = adapter.get("targets")
        default_target = adapter.get("default_target")
        index_register = str(adapter.get("index_register", "")).lower()
        if (
            len(tables) != 1
            or not isinstance(targets, list)
            or not targets
            or not all(isinstance(item, str) for item in targets)
            or not isinstance(default_target, str)
        ):
            return "", {}, ["MPROJ_LM_JUMP_TABLE_PLAN_INCOMPLETE"]
        table = tables[0]
        if (
            int(table.get("entry_count", 0)) != len(targets)
            or table.get("index_register") != index_register
            or table.get("bounds_proof")
            != "immediate_unsigned_guard_on_same_index_register"
        ):
            return "", {}, ["MPROJ_LM_JUMP_TABLE_BOUNDS_MISMATCH"]
        number = register_number(index_register)
        symbol_pattern = re.compile(r"[A-Za-z_.$][A-Za-z0-9_.$]*\Z")
        if number is None or any(not symbol_pattern.fullmatch(item) for item in [*targets, default_target]):
            return "", {}, ["MPROJ_LM_JUMP_TABLE_TARGET_INVALID"]
        by_offset = {
            int(item.get("offset", -1)): item for item in instructions
        }
        function_start = int(table["table_address"]) - int(table["table_offset"])
        source_targets = [
            *table.get("target_offsets", []),
            int(table["default_target"]) - function_start,
        ]
        expected_symbols = [*targets, default_target]
        if len(source_targets) != len(expected_symbols):
            return "", {}, ["MPROJ_LM_JUMP_TABLE_TARGET_COUNT_MISMATCH"]
        for offset, expected in zip(source_targets, expected_symbols, strict=True):
            branch = by_offset.get(int(offset))
            if (
                branch is None
                or str(branch.get("mnemonic", "")).lower().replace(".w", "") != "b"
                or target_label_at(branch) != expected
            ):
                return "", {}, ["MPROJ_LM_JUMP_TABLE_VENEER_MISMATCH"]
        lines = [
            f"    cmp w{number}, #{len(targets) - 1}",
            "    b.hi .Lmproj_switch_default",
            "    adr x8, .Lmproj_switch_table",
            f"    ldrsw x9, [x8, w{number}, uxtw #2]",
            "    add x9, x8, x9",
            "    br x9",
        ]
        for ordinal, target in enumerate(targets):
            lines.extend([f".Lmproj_switch_case_{ordinal}:", f"    b {target}"])
        lines.extend([".Lmproj_switch_default:", f"    b {default_target}"])
        while len(lines) % 2:
            lines.append("    nop")
        lines.extend(["    .p2align 2", ".Lmproj_switch_table:"])
        lines.extend(
            f"    .word .Lmproj_switch_case_{ordinal}-.Lmproj_switch_table"
            for ordinal in range(len(targets))
        )
        return "\n".join(lines) + "\n", {
            **base_plan,
            "reason_code": "MPROJ_NATIVE_BOUNDED_JUMP_TABLE",
            "native_function_kind": "mproj_native_bounded_jump_table",
            "entry_count": len(targets),
            "targets": list(targets),
            "default_target": default_target,
            "bounds_proof": table["bounds_proof"],
        }, []

    if kind == "native_tls_pointer":
        destination = str(adapter.get("destination_register", "")).lower()
        number = register_number(destination)
        operand_text = str(instructions[0].get("operands", "")).lower() if instructions else ""
        if (
            mnemonics != ["mrc", "bx"]
            or number is None
            or register_at(instructions[1], 0) != "lr"
            or destination not in operand_text
            or "c13" not in operand_text
            or "c0" not in operand_text
        ):
            return "", {}, ["MPROJ_LM_TLS_READ_SHAPE_MISMATCH"]
        return f"    mrs x{number}, tpidr_el0\n    ret\n", {
            **base_plan,
            "reason_code": "MPROJ_NATIVE_TLS_ADAPTER",
            "native_function_kind": "mproj_native_tls_pointer",
            "tls_model": "aarch64_tpidr_el0",
        }, []

    if kind == "reviewed_syscall":
        source_number = adapter.get("source_number")
        target_number = adapter.get("target_number")
        argument_registers = adapter.get("argument_registers", [])
        if (
            mnemonics != ["mov", "svc", "bx"]
            or register_at(instructions[0], 0) != "r7"
            or immediate_at(instructions[0], 1) != source_number
            or immediate_at(instructions[1], 0) not in {0, None}
            or register_at(instructions[2], 0) != "lr"
            or isinstance(target_number, bool)
            or not isinstance(target_number, int)
            or not 0 <= target_number <= 0xFFFF
            or not isinstance(argument_registers, list)
            or argument_registers != [f"r{index}" for index in range(len(argument_registers))]
            or len(argument_registers) > 6
        ):
            return "", {}, ["MPROJ_LM_REVIEWED_SYSCALL_SHAPE_MISMATCH"]
        return f"    mov x8, #{target_number}\n    svc #0\n    ret\n", {
            **base_plan,
            "reason_code": "MPROJ_NATIVE_REVIEWED_SYSCALL",
            "native_function_kind": "mproj_native_reviewed_syscall",
            "source_syscall_number": source_number,
            "target_syscall_number": target_number,
            "argument_registers": argument_registers,
        }, []

    if kind == "arm_helper_memory_barrier":
        helper = str(adapter.get("source_helper", ""))
        calls = {str(item).split("@", 1)[0] for item in packet.get("calls", [])}
        helper_addresses = {
            int(address["target_guest_address"])
            for inspection in inspections
            for address in inspection["fixed_address_audit"]["addresses"]
            if address.get("target_kind") == "arm_kernel_helper_page"
            and isinstance(address.get("target_guest_address"), int)
        }
        approved_address = adapter.get("source_address")
        if (
            mnemonics not in (["bl", "bx"], ["blx", "bx"], ["b"])
            or helper not in calls
            or not isinstance(approved_address, int)
            or approved_address not in helper_addresses
        ):
            return "", {}, ["MPROJ_LM_ARM_HELPER_PROOF_MISMATCH"]
        return "    dmb ish\n    ret\n", {
            **base_plan,
            "reason_code": "MPROJ_NATIVE_REVIEWED_ARM_HELPER",
            "native_function_kind": "mproj_native_arm_memory_barrier",
            "source_helper": helper,
            "source_address": f"0x{approved_address:x}",
        }, []

    if kind == "native_aapcs_frame":
        register_names = [
            str(operand.get("name", "")).lower()
            for instruction in instructions
            for operand in instruction.get("operands", [])
            if operand.get("type") == "register"
        ]
        if mnemonics != ["push", "pop"] or register_names != ["lr", "pc"]:
            return "", {}, ["MPROJ_LM_AAPCS_FRAME_SHAPE_MISMATCH"]
        body = (
            "    stp x29, x30, [sp, #-16]!\n"
            "    .cfi_def_cfa_offset 16\n"
            "    .cfi_offset x29, -16\n"
            "    .cfi_offset x30, -8\n"
            "    mov x29, sp\n"
            "    ldp x29, x30, [sp], #16\n"
            "    .cfi_def_cfa_offset 0\n"
            "    ret\n"
        )
        return body, {
            **base_plan,
            "reason_code": "MPROJ_NATIVE_FAULT_SAFE_AAPCS_FRAME",
            "native_function_kind": "mproj_native_aapcs_frame",
            "fault_contract": "native_stack_frame_only_no_guest_data_multi_access",
        }, []

    return "", {}, ["MPROJ_LM_ADAPTER_KIND_UNSUPPORTED"]


def _record_native_edge_admission(
    milestone_l_plan: dict[str, Any], edge_plan: dict[str, Any]
) -> None:
    reason_code = str(edge_plan["reason_code"])
    category_by_kind = {
        "indirect_tail_call": "indirect_control_flow",
        "indirect_call": "indirect_control_flow",
        "jump_table_dispatch": "jump_table",
        "native_tls_pointer": "tls",
        "reviewed_syscall": "raw_syscall",
        "arm_helper_memory_barrier": "arm_kernel_helper",
        "native_aapcs_frame": "fault_sensitive_multi_access",
    }
    category_name = category_by_kind[str(edge_plan["kind"])]
    category = milestone_l_plan["categories"][category_name]
    category.update(
        {
            "observed": True,
            "resolution": str(edge_plan["native_function_kind"]),
            "reason_code": reason_code,
        }
    )
    unwind = milestone_l_plan["categories"]["signal_or_unwind"]
    if unwind["observed"]:
        unwind.update(
            {
                "resolution": "native_dwarf_cfi",
                "reason_code": "MPROJ_NATIVE_UNWIND_CFI",
            }
        )
    milestone_l_plan["observed_categories"] = sorted(
        name
        for name, value in milestone_l_plan["categories"].items()
        if value["observed"]
    )
    milestone_l_plan["named_results"] = sorted(
        {
            str(value["reason_code"])
            for value in milestone_l_plan["categories"].values()
            if value.get("reason_code")
        }
    )
    milestone_l_plan["admission"] = {
        "status": "native",
        "reason_code": reason_code,
        "proof": edge_plan,
    }


def _milestone_l_summary(functions: dict[str, dict[str, Any]]) -> dict[str, Any]:
    category_counts: dict[str, int] = {}
    resolution_counts: dict[str, dict[str, int]] = {}
    named_result_counts: dict[str, int] = {}
    admitted_reason_counts: dict[str, int] = {}
    for evidence in functions.values():
        plan = evidence["milestone_l_plan"]
        for name, category in plan["categories"].items():
            if not category["observed"]:
                continue
            category_counts[name] = category_counts.get(name, 0) + 1
            resolution = str(category["resolution"])
            bucket = resolution_counts.setdefault(name, {})
            bucket[resolution] = bucket.get(resolution, 0) + 1
        for reason in plan["named_results"]:
            name = str(reason)
            named_result_counts[name] = named_result_counts.get(name, 0) + 1
        if evidence["status"] == "native":
            reason = str(evidence["reason_code"])
            admitted_reason_counts[reason] = admitted_reason_counts.get(reason, 0) + 1
    return {
        "plan_schema_version": 1,
        "category_function_counts": dict(sorted(category_counts.items())),
        "category_resolution_counts": {
            name: dict(sorted(counts.items()))
            for name, counts in sorted(resolution_counts.items())
        },
        "named_result_counts": dict(sorted(named_result_counts.items())),
        "native_admission_reason_counts": dict(sorted(admitted_reason_counts.items())),
        "native_exclusive_atomic_functions": admitted_reason_counts.get(
            "MPROJ_NATIVE_EXCLUSIVE_SEQUENCE", 0
        ),
        "native_linear_fragment_functions": admitted_reason_counts.get(
            "MPROJ_NATIVE_LINEAR_FRAGMENT_FUNCTION", 0
        ),
        "unsupported_and_unplanned_cases_fail_closed": True,
        "classification_is_not_admission": True,
    }


def _milestone_l_edge_case_plan(
    packet: dict[str, Any], inspections: list[dict[str, Any]]
) -> dict[str, Any]:
    """Give every Milestone-L family an explicit native/helper/stop outcome."""

    instructions = list(packet.get("instructions", []))
    mnemonics = [
        str(item.get("mnemonic", "")).lower().replace(".w", "")
        for item in instructions
    ]
    fixed = [
        address
        for inspection in inspections
        for address in inspection["fixed_address_audit"]["addresses"]
    ]
    fixed_kinds = {str(item.get("target_kind", "")) for item in fixed}
    operand_text = " ".join(
        str(item.get("operands", "")).lower() for item in instructions
    )
    exclusive = sorted(
        {
            mnemonic
            for mnemonic in mnemonics
            if mnemonic.startswith(("ldrex", "strex", "ldaex", "stlex"))
            or mnemonic in {"swp", "swpb"}
        }
    )
    multi_access = sorted(
        {
            mnemonic
            for mnemonic in mnemonics
            if mnemonic.startswith(("ldm", "stm"))
            or mnemonic in {"push", "pop", "ldrd", "strd", "swp", "swpb"}
        }
    )
    syscalls = sorted({item for item in mnemonics if item in {"svc", "swi"}})
    helper_addresses = sorted(
        {
            int(item["target_guest_address"])
            for item in fixed
            if item.get("target_kind") == "arm_kernel_helper_page"
            and isinstance(item.get("target_guest_address"), int)
        }
    )
    tls_observed = (
        "guest_elf_tls" in fixed_kinds
        or any(item in {"mrc", "mcr"} for item in mnemonics)
        and "c13" in operand_text
    )
    pointer_kinds = sorted(
        fixed_kinds
        & {
            "guest_elf_readonly_data",
            "guest_elf_writable_data",
            "guest_elf_readonly_segment",
            "guest_elf_writable_segment",
            "guest_source_mapping",
        }
    )
    indirect = bool(packet.get("has_indirect_control_flow"))
    jump_table = bool(packet.get("has_switch")) or any(
        item in {"tbb", "tbh"} for item in mnemonics
    )
    unwind = packet.get("extraction_evidence", {}).get("unwind")
    calls = {str(item).split("@", 1)[0] for item in packet.get("calls", [])}
    self_modifying = any("cacheflush" in item.lower() for item in calls)

    def outcome(
        observed: bool,
        *,
        resolution: str,
        reason_code: str | None = None,
        evidence: Any = None,
    ) -> dict[str, Any]:
        value: dict[str, Any] = {
            "observed": observed,
            "resolution": resolution if observed else "not_present",
        }
        if observed and reason_code:
            value["reason_code"] = reason_code
        if observed and evidence is not None and evidence != [] and evidence != {}:
            value["evidence"] = evidence
        return value

    atomic_supported_shape = bool(exclusive) and all(
        item in {"ldrex", "strex"} for item in exclusive
    )
    categories = {
        "indirect_control_flow": outcome(
            indirect and not jump_table,
            resolution="stop_unproven_target_set",
            reason_code="MPROJ_L_INDIRECT_TARGET_SET_UNPROVEN",
        ),
        "jump_table": outcome(
            jump_table,
            resolution="stop_unproven_table_bounds",
            reason_code="MPROJ_L_JUMP_TABLE_BOUNDS_UNPROVEN",
            evidence=sorted({item for item in mnemonics if item in {"tbb", "tbh"}}),
        ),
        "pointer_width": outcome(
            bool(pointer_kinds),
            resolution="lp64_relocation_or_adapter_required",
            reason_code="MPROJ_L_32BIT_POINTER_MIGRATION_REQUIRED",
            evidence=pointer_kinds,
        ),
        "raw_syscall": outcome(
            bool(syscalls),
            resolution="stop_until_syscall_number_and_abi_are_proven",
            reason_code="MPROJ_L_RAW_SYSCALL_LOWERING_REQUIRED",
            evidence=syscalls,
        ),
        "arm_kernel_helper": outcome(
            bool(helper_addresses),
            resolution="reviewed_native_helper_required",
            reason_code="MPROJ_L_ARM_HELPER_ADAPTER_REQUIRED",
            evidence=[f"0x{item:x}" for item in helper_addresses],
        ),
        "tls": outcome(
            tls_observed,
            resolution="aarch64_tls_symbol_relocation_required",
            reason_code="MPROJ_L_TLS_RELOCATION_REQUIRED",
        ),
        "exclusive_atomic_sequence": outcome(
            bool(exclusive),
            resolution=(
                "paired_32bit_aarch64_exclusive_candidate"
                if atomic_supported_shape
                else "stop_unproven_width_or_order"
            ),
            reason_code=(
                "MPROJ_L_ATOMIC_CANONICAL_PROOF_REQUIRED"
                if atomic_supported_shape
                else "MPROJ_L_ATOMIC_WIDTH_OR_ORDER_UNPROVEN"
            ),
            evidence=exclusive,
        ),
        "fault_sensitive_multi_access": outcome(
            bool(multi_access),
            resolution="deterministic_partial_effect_helper_required",
            reason_code="MPROJ_L_FAULT_PARTIAL_EFFECT_HELPER_REQUIRED",
            evidence=multi_access,
        ),
        "signal_or_unwind": outcome(
            bool(unwind and unwind.get("kind") != "cantunwind"),
            resolution="native_cfi_or_signal_metadata_required",
            reason_code="MPROJ_L_NATIVE_UNWIND_METADATA_REQUIRED",
            evidence=unwind,
        ),
        "self_modifying_code": outcome(
            self_modifying,
            resolution="unsupported_native_aot",
            reason_code="MPROJ_L_SELF_MODIFYING_CODE_UNSUPPORTED",
            evidence=sorted(item for item in calls if "cacheflush" in item.lower()),
        ),
    }
    return {
        "schema_version": 1,
        "categories": categories,
        "observed_categories": sorted(
            name for name, value in categories.items() if value["observed"]
        ),
        "named_results": sorted(
            str(value["reason_code"])
            for value in categories.values()
            if value.get("reason_code")
        ),
        "classification_is_not_admission": True,
        "admission": {"status": "not_admitted"},
    }


def _assembly_has_exclusive_sequence(assembly: str) -> bool:
    return any(
        line.strip().lower().startswith(("ldxr ", "ldaxr "))
        for line in assembly.splitlines()
    ) and any(
        line.strip().lower().startswith(("stxr ", "stlxr "))
        for line in assembly.splitlines()
    )


def _portable_leaf_assembly(code: bytes) -> tuple[str, list[str]]:
    if not code or len(code) % 4:
        return "", ["MPROJ_UNDECODABLE_AARCH64"]
    try:
        import capstone
    except ImportError as error:  # pragma: no cover - package dependency
        raise MprojCacheError("capstone is required for Mproj fragment inspection") from error
    decoder = capstone.Cs(capstone.CS_ARCH_ARM64, capstone.CS_MODE_LITTLE_ENDIAN)
    decoder.detail = True
    decoder.skipdata = False
    instructions = list(decoder.disasm(code, 0))
    cursor = 0
    contiguous = True
    for item in instructions:
        if int(item.address) != cursor or int(item.size) != 4:
            contiguous = False
            break
        cursor += int(item.size)
    if not instructions or not contiguous or cursor != len(code):
        return "", ["MPROJ_UNDECODABLE_AARCH64"]
    instructions = _normalize_binding0_leaf(instructions)
    if not instructions:
        return "", ["MPROJ_EMPTY_NATIVE_LEAF"]
    errors: list[str] = []
    lines: list[str] = []
    instruction_starts = {int(item.address) for item in instructions}
    branch_targets: set[int] = set()
    for instruction in instructions:
        mnemonic = instruction.mnemonic.lower()
        if not (
            mnemonic == "b"
            or mnemonic in {"cbz", "cbnz", "tbz", "tbnz"}
            or mnemonic.startswith("b.")
        ):
            continue
        target = _direct_control_target(instruction)
        if target is None or target not in instruction_starts:
            errors.append("MPROJ_NONLOCAL_NATIVE_BRANCH")
            continue
        branch_targets.add(target)
    for ordinal, instruction in enumerate(instructions):
        mnemonic = instruction.mnemonic.lower()
        if instruction.address in branch_targets:
            lines.append(f".Lmproj_{instruction.address:04x}:")
        if mnemonic == "ret":
            if ordinal != len(instructions) - 1 or instruction.op_str.strip() not in {"", "x30"}:
                errors.append("MPROJ_NONSTANDARD_RETURN")
        elif (
            mnemonic == "b"
            or mnemonic in {"cbz", "cbnz", "tbz", "tbnz"}
            or mnemonic.startswith("b.")
        ):
            target = _direct_control_target(instruction)
            if target is None or target not in instruction_starts:
                errors.append("MPROJ_NONLOCAL_NATIVE_BRANCH")
        elif mnemonic not in _PURE_LEAF_MNEMONICS:
            errors.append(f"MPROJ_NONPORTABLE_INSTRUCTION:{mnemonic}")
        operands = instruction.op_str.lower()
        for register in _register_tokens(operands):
            if register in {"sp", "wsp", "xzr", "wzr"}:
                if register in {"sp", "wsp"}:
                    errors.append("MPROJ_STACK_STATE")
                continue
            number = int(register[1:])
            if number > 8:
                errors.append(f"MPROJ_PRIVATE_REGISTER:{register}")
        line = f"    {instruction.mnemonic}"
        operands = instruction.op_str
        if mnemonic == "b" or mnemonic.startswith("b."):
            target = _direct_control_target(instruction)
            if target in instruction_starts:
                operands = f".Lmproj_{target:04x}"
        elif mnemonic in {"cbz", "cbnz", "tbz", "tbnz"}:
            target = _direct_control_target(instruction)
            if target in instruction_starts:
                prefix, separator, _ = instruction.op_str.rpartition(",")
                operands = (
                    f"{prefix}{separator} .Lmproj_{target:04x}"
                    if separator
                    else f".Lmproj_{target:04x}"
                )
        if operands:
            line += f" {operands}"
        lines.append(line)
    if instructions[-1].mnemonic.lower() != "ret":
        errors.append("MPROJ_MISSING_NATIVE_RETURN")
    return "\n".join(lines) + "\n", list(dict.fromkeys(errors))


def _normalize_binding0_leaf(instructions: list[Any]) -> list[Any]:
    """Remove only the observed binding-0 VM entry/return bookkeeping.

    Binding profile zero maps guest r0-r12 directly to w0-w12, with guest SP,
    LR, and PC in x13/w14/w15.  Straight native leaves do not need Mproj's PC
    reconstruction or its preservation of guest NZCV across the ABI boundary.
    No stack, call, dispatcher, or alternate-binding normalization happens here.
    """

    result = list(instructions)
    signatures = [_instruction_signature(item) for item in result]
    if signatures and (
        signatures[0][0] in {"add", "sub"}
        and signatures[0][1].startswith("w28,w15,#")
    ):
        del result[0]
        if result:
            mnemonic, operands = _instruction_signature(result[0])
            if mnemonic in {"add", "sub"} and operands.startswith("w28,w28,#"):
                del result[0]
    elif len(signatures) >= 2 and (
        signatures[0][0] == "mov"
        and signatures[0][1].startswith("w28,#")
        and signatures[1] == ("add", "w28,w15,w28")
    ):
        del result[:2]

    restore = [
        ("mrs", "x17,nzcv"),
        ("and", "w17,w17,#0xc0000000"),
        ("and", "w24,w24,#0x30000000"),
        ("orr", "w17,w17,w24"),
        ("msr", "nzcv,x17"),
    ]
    while True:
        signatures = [_instruction_signature(item) for item in result]
        restore_at = next(
            (
                index
                for index in range(len(signatures) - len(restore) + 1)
                if signatures[index:index + len(restore)] == restore
            ),
            None,
        )
        if restore_at is None:
            break
        save_at = next(
            (
                index
                for index in range(restore_at - 1, -1, -1)
                if signatures[index] == ("mrs", "x24,nzcv")
            ),
            None,
        )
        if save_at is None:
            break
        intervening = " ".join(item.op_str.lower() for item in result[save_at + 1:restore_at])
        if _register_tokens(intervening) and any(
            register in {"x24", "w24"} for register in _register_tokens(intervening)
        ):
            break
        del result[restore_at:restore_at + len(restore)]
        del result[save_at]

    ret_at = next(
        (
            index
            for index, item in enumerate(result)
            if item.mnemonic.lower() == "ret"
        ),
        None,
    )
    if ret_at is not None and ret_at + 1 < len(result):
        control_before_return = any(
            item.mnemonic.lower() in {
                "b",
                "bl",
                "blr",
                "br",
                "cbz",
                "cbnz",
                "tbz",
                "tbnz",
            }
            or item.mnemonic.lower().startswith("b.")
            for item in result[:ret_at]
        )
        if not control_before_return:
            del result[ret_at + 1:]
    # Fragment ranges can retain a shared retry tail after a native return.
    # Recompute reachability before recognizing the adjacent return marker.
    reachable = _reachable_normalized_instruction_addresses(result)
    result = [item for item in result if item.address in reachable]
    if len(result) >= 2 and (
        _instruction_signature(result[-2]) == ("mov", "w15,w14")
        and result[-1].mnemonic.lower() == "ret"
    ):
        del result[-2]
    return result


def _paired_leaf_semantics(packet: dict[str, Any], assembly: str) -> list[str]:
    """Compare narrow leaf semantics without requiring one-to-one instructions."""

    source = _canonical_source_leaf(packet.get("instructions", []))
    target = _canonical_target_leaf(assembly)
    if source is None:
        return ["MPROJ_PAIRED_SOURCE_SEMANTICS_UNSUPPORTED"]
    if target is None:
        return ["MPROJ_PAIRED_TARGET_SEMANTICS_UNSUPPORTED"]
    if source != target:
        return ["MPROJ_PAIRED_SEMANTICS_MISMATCH"]
    return []


def _canonical_source_leaf(
    instructions: list[dict[str, Any]],
) -> list[tuple[Any, ...]] | None:
    import re

    result: list[tuple[Any, ...]] = []
    semantic_offsets: dict[int, int] = {}
    for instruction in instructions:
        mnemonic = str(instruction.get("mnemonic", "")).lower().split(".", 1)[0]
        operands = instruction.get("operands", [])
        semantic_offsets[int(instruction.get("offset", 0))] = len(result)
        if mnemonic in {"nop", "yield"}:
            continue
        if (
            mnemonic == "bx"
            and len(operands) == 1
            and operands[0].get("type") == "register"
            and operands[0].get("name") == "lr"
        ):
            result.append(("return",))
        elif mnemonic in {"mov", "movs"} and len(operands) == 2:
            destination = _canonical_guest_register(operands[0])
            value = _canonical_source_value(operands[1])
            if destination is None or value is None:
                return None
            result.append(("move32", destination, value))
        elif mnemonic in {"add", "adds"} and len(operands) in {2, 3}:
            destination = _canonical_guest_register(operands[0])
            source = (
                destination
                if len(operands) == 2
                else _canonical_guest_register(operands[1])
            )
            value = _canonical_source_value(operands[-1])
            if destination is None or source is None or value is None:
                return None
            result.append(("add32", destination, source, value))
        elif mnemonic == "ldr" and len(operands) == 2:
            destination = _canonical_guest_register(operands[0])
            memory = operands[1]
            if destination is None or memory.get("type") != "memory":
                return None
            base = _canonical_register_name(str(memory.get("base", "")))
            if base is None or memory.get("index") is not None or instruction.get("writeback"):
                return None
            result.append(
                ("load32", destination, base, int(memory.get("displacement", 0)))
            )
        elif mnemonic in {"ldrex", "ldaex"} and len(operands) == 2:
            destination = _canonical_guest_register(operands[0])
            memory = operands[1]
            if destination is None or memory.get("type") != "memory":
                return None
            base = _canonical_register_name(str(memory.get("base", "")))
            if (
                base is None
                or memory.get("index") is not None
                or int(memory.get("displacement", 0)) != 0
                or instruction.get("writeback")
            ):
                return None
            result.append(
                (
                    "exclusive_load32",
                    destination,
                    base,
                    "acquire" if mnemonic == "ldaex" else "relaxed",
                )
            )
        elif mnemonic in {"strex", "stlex"} and len(operands) == 3:
            status = _canonical_guest_register(operands[0])
            value = _canonical_guest_register(operands[1])
            memory = operands[2]
            if status is None or value is None or memory.get("type") != "memory":
                return None
            base = _canonical_register_name(str(memory.get("base", "")))
            if (
                base is None
                or memory.get("index") is not None
                or int(memory.get("displacement", 0)) != 0
                or instruction.get("writeback")
            ):
                return None
            result.append(
                (
                    "exclusive_store32",
                    status,
                    value,
                    base,
                    "release" if mnemonic == "stlex" else "relaxed",
                )
            )
        elif mnemonic == "cmp" and len(operands) == 2:
            left = _canonical_guest_register(operands[0])
            right = _canonical_source_value(operands[1])
            if left is None or right is None:
                return None
            result.append(("compare32", left, right))
        elif mnemonic == "bne" and len(operands) == 1:
            target = operands[0]
            if target.get("type") != "target":
                return None
            match = re.fullmatch(r"\.Lsrc_([0-9a-f]+)", str(target.get("label", "")))
            if match is None:
                return None
            target_offset = int(match.group(1), 16)
            if target_offset not in semantic_offsets:
                return None
            result.append(("branch_if_not_equal", semantic_offsets[target_offset]))
        elif mnemonic == "dmb":
            result.append(("dmb",))
        else:
            return None
    return result


def _canonical_target_leaf(assembly: str) -> list[tuple[Any, ...]] | None:
    import re

    result: list[tuple[Any, ...]] = []
    label_indices: dict[str, int] = {}
    lines = [
        " ".join(raw_line.strip().lower().split())
        for raw_line in assembly.splitlines()
        if raw_line.strip()
    ]
    for line_index, line in enumerate(lines):
        if line.endswith(":"):
            label_indices[line[:-1]] = len(result)
            continue
        if line == "ret":
            result.append(("return",))
            continue
        if line == "dmb ish":
            result.append(("dmb",))
            continue
        # Mproj materializes MOVS flag behavior as MOV+CMP. NZCV is not part of
        # the native function ABI, so the compare has no observable leaf result.
        if re.fullmatch(r"cmp w[0-9]+, #0", line):
            following = next(
                (
                    candidate
                    for candidate in lines[line_index + 1:]
                    if not candidate.endswith(":")
                ),
                "",
            )
            if not following.startswith("b."):
                continue
        if re.fullmatch(r"orr w([0-9]+), w\1, w\1", line):
            continue
        match = re.fullmatch(r"mov w([0-9]+), (w[0-9]+|#-?(?:0x[0-9a-f]+|[0-9]+))", line)
        if match:
            value: tuple[str, Any]
            if match.group(2).startswith("#"):
                value = ("constant", int(match.group(2)[1:], 0))
            else:
                value = ("register", match.group(2))
            if value == ("register", f"w{match.group(1)}"):
                continue
            result.append(("move32", f"w{match.group(1)}", value))
            continue
        match = re.fullmatch(
            r"adds? w([0-9]+), w([0-9]+), #(-?(?:0x[0-9a-f]+|[0-9]+))",
            line,
        )
        if match:
            result.append(
                (
                    "add32",
                    f"w{match.group(1)}",
                    f"w{match.group(2)}",
                    ("constant", int(match.group(3), 0)),
                )
            )
            continue
        match = re.fullmatch(
            r"ldr w([0-9]+), \[x([0-9]+)(?:, #(-?(?:0x[0-9a-f]+|[0-9]+)))?\]",
            line,
        )
        if match:
            result.append(
                (
                    "load32",
                    f"w{match.group(1)}",
                    f"w{match.group(2)}",
                    int(match.group(3) or "0", 0),
                )
            )
            continue
        match = re.fullmatch(r"(ldxr|ldaxr) w([0-9]+), \[x([0-9]+)\]", line)
        if match:
            result.append(
                (
                    "exclusive_load32",
                    f"w{match.group(2)}",
                    f"w{match.group(3)}",
                    "acquire" if match.group(1) == "ldaxr" else "relaxed",
                )
            )
            continue
        match = re.fullmatch(
            r"(stxr|stlxr) w([0-9]+), w([0-9]+), \[x([0-9]+)\]", line
        )
        if match:
            result.append(
                (
                    "exclusive_store32",
                    f"w{match.group(2)}",
                    f"w{match.group(3)}",
                    f"w{match.group(4)}",
                    "release" if match.group(1) == "stlxr" else "relaxed",
                )
            )
            continue
        match = re.fullmatch(
            r"cmp w([0-9]+), (w[0-9]+|#-?(?:0x[0-9a-f]+|[0-9]+))", line
        )
        if match:
            right = (
                ("constant", int(match.group(2)[1:], 0))
                if match.group(2).startswith("#")
                else ("register", match.group(2))
            )
            result.append(("compare32", f"w{match.group(1)}", right))
            continue
        match = re.fullmatch(r"b\.ne (\.lmproj_[0-9a-f]+)", line)
        if match:
            if match.group(1) not in label_indices:
                return None
            result.append(("branch_if_not_equal", label_indices[match.group(1)]))
            continue
        return None
    return result


def _canonical_guest_register(operand: dict[str, Any]) -> str | None:
    if operand.get("type") != "register":
        return None
    return _canonical_register_name(str(operand.get("name", "")))


def _canonical_register_name(name: str) -> str | None:
    aliases = {"sl": "r10", "fp": "r11", "ip": "r12"}
    normalized = aliases.get(name.lower(), name.lower())
    if normalized.startswith("r") and normalized[1:].isdigit():
        number = int(normalized[1:])
        if 0 <= number <= 12:
            return f"w{number}"
    return None


def _canonical_source_value(operand: dict[str, Any]) -> tuple[str, Any] | None:
    if operand.get("type") == "immediate":
        return ("constant", int(operand.get("value", 0)))
    register = _canonical_guest_register(operand)
    return ("register", register) if register is not None else None


def _instruction_signature(instruction: Any) -> tuple[str, str]:
    return (
        instruction.mnemonic.lower(),
        "".join(instruction.op_str.lower().split()),
    )


def _register_tokens(operands: str) -> list[str]:
    import re

    return re.findall(r"(?<![a-z0-9_])(?:[xw](?:[0-9]|[12][0-9]|30)|[xw]zr|sp|wsp)(?![a-z0-9_])", operands)


def _immediate_values(operands: str) -> list[int]:
    import re

    result: list[int] = []
    for value in re.findall(r"#(-?(?:0x[0-9a-f]+|[0-9]+))", operands):
        try:
            result.append(int(value, 0))
        except ValueError:  # pragma: no cover - regex restricts the grammar
            pass
    return result


def _elf_build_id(path: Path) -> str:
    try:
        from elftools.elf.elffile import ELFFile
    except ImportError as error:  # pragma: no cover - package dependency
        raise MprojCacheError("pyelftools is required for Mproj identity checks") from error
    with path.open("rb") as handle:
        elf = ELFFile(handle)
        for section in elf.iter_sections():
            if not hasattr(section, "iter_notes"):
                continue
            for note in section.iter_notes():
                if note.get("n_type") != "NT_GNU_BUILD_ID":
                    continue
                description = note.get("n_desc", "")
                if isinstance(description, bytes):
                    return description.hex()
                return str(description).lower()
    return ""


def _validate_cache_source_identity(cache: MprojCache, source_path: Path) -> None:
    """Require the cache's strongest available identity to match the source."""

    resolved_source = source_path.resolve()
    stat = resolved_source.stat()
    if stat.st_size != cache.source_size:
        raise MprojCacheError("MPROJ_SOURCE_SIZE: cache source size does not match")
    build_id = _elf_build_id(resolved_source)
    if cache.source_signature_kind == "gnu_build_id":
        if build_id != cache.source_build_id:
            raise MprojCacheError("MPROJ_SOURCE_BUILD_ID: cache belongs to another ELF")
        return
    if cache.source_signature_kind == "bounded_crc32":
        with resolved_source.open("rb") as handle:
            handle.seek(cache.source_signature_offset)
            signed_bytes = handle.read(cache.source_signature_size)
        actual_crc32 = zlib.crc32(signed_bytes) & 0xFFFF_FFFF
        if actual_crc32 != cache.source_crc32:
            raise MprojCacheError("MPROJ_SOURCE_CRC: cache belongs to another ELF")
        return
    cache_time_ns = (
        cache.source_mtime_seconds * 1_000_000_000
        + cache.source_mtime_nanoseconds
    )
    if (
        stat.st_ino != cache.source_inode
        or stat.st_dev != cache.source_device
        or stat.st_mtime_ns != cache_time_ns
    ):
        raise MprojCacheError(
            "MPROJ_SOURCE_IDENTITY: build-ID-free source metadata does not match"
        )


def _validate_native_binary(path: Path) -> None:
    if not path.is_file():
        raise MprojCacheError(f"Mproj pretranslator does not exist: {path}")
    machine, machine_name = _elf_machine(path)
    host = platform.machine().lower()
    expected = 183 if host in {"aarch64", "arm64"} else 62 if host in {"x86_64", "amd64"} else None
    if expected is None:
        raise MprojCacheError(f"MPROJ_HOST_MACHINE: unsupported host {host}")
    if machine != expected:
        raise MprojCacheError(
            f"MPROJ_BINARY_MACHINE: {machine_name} binary cannot run natively on {host}"
        )


def _elf_machine(path: Path) -> tuple[int, str]:
    header = path.read_bytes()[:64]
    if len(header) < 20 or header[:4] != b"\x7fELF" or header[4:6] != b"\x02\x01":
        raise MprojCacheError("MPROJ_BINARY_ELF: pretranslator is not ELF64 little-endian")
    machine = struct.unpack_from("<H", header, 18)[0]
    return machine, {62: "x86_64", 183: "AArch64"}.get(machine, f"machine-{machine}")


def _u32(data: bytes, offset: int) -> int:
    return struct.unpack_from("<I", data, offset)[0]


def _u64(data: bytes, offset: int) -> int:
    return struct.unpack_from("<Q", data, offset)[0]


def _pair(data: bytes, offset: int) -> tuple[int, int]:
    return struct.unpack_from("<II", data, offset)


def _checked_range(
    name: str, offset: int, count: int, total: int, *, scale: int = 1
) -> int:
    if offset < MPROJ_HEADER_SIZE or offset > total:
        raise MprojCacheError(f"MPROJ_BOUNDS: {name} offset is outside the cache")
    size = count * scale
    end = offset + size
    if end < offset or end > total:
        raise MprojCacheError(f"MPROJ_BOUNDS: {name} extends past EOF")
    return end

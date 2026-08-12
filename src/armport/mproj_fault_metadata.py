"""Exact decoder and corpus validator for Mproj v15 fault metadata streams."""

from __future__ import annotations

import hashlib
from collections import Counter, defaultdict
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from .io import sha256_file, stable_digest
from .mproj_bridge import MprojCache, MprojCacheError, _validate_cache_source_identity

MPROJ_FAULT_METADATA_SCHEMA_VERSION = 2
MPROJ_FAULT_METADATA_BACKEND_VERSION = "mx64-v15-metadata-decode-v2-return-state"
_EMPTY_SLOT = 0xFFFF_FFFF


@dataclass(frozen=True, slots=True)
class MprojDecodedMetadataEvent:
    kind: str
    encoded_offset: int
    cache_instruction_offset: int
    guest_pc: int
    adjust_register: int | None = None
    adjust_offset: int = 0
    restart_sequence_length: int = 0
    is_ras_pop: bool = False
    instruction_units: int = 0
    instruction_state_bit: int = 0
    instruction_state_code: int = 0
    instruction_state_aux: int = 0
    return_state: bytes = b""

    def __post_init__(self) -> None:
        if len(self.return_state) != 34:
            raise MprojCacheError(
                "MPROJ_FAULT_METADATA_RETURN_STATE: event snapshot must be 34 bytes"
            )

    def as_record(self) -> dict[str, Any]:
        return {
            "kind": self.kind,
            "encoded_offset": self.encoded_offset,
            "cache_instruction_offset": self.cache_instruction_offset,
            "guest_pc": f"0x{self.guest_pc:x}",
            "adjust_register": self.adjust_register,
            "adjust_offset": self.adjust_offset,
            "restart_sequence_length": self.restart_sequence_length,
            "is_ras_pop": self.is_ras_pop,
            "instruction_units": self.instruction_units,
            "instruction_state_bit": self.instruction_state_bit,
            "instruction_state_code": self.instruction_state_code,
            "instruction_state_aux": self.instruction_state_aux,
            "return_state_hex": self.return_state.hex(),
            "return_state_sha256": hashlib.sha256(self.return_state).hexdigest(),
        }


@dataclass(frozen=True, slots=True)
class MprojFaultMetadataEvidence:
    records: tuple[dict[str, Any], ...]
    report: dict[str, Any]


def decode_mproj_metadata_stream(
    data: bytes,
    *,
    initial_cache_instruction_offset: int,
    initial_guest_pc: int,
    initial_state_code: int,
    initial_state_aux: int,
    initial_return_state: bytes,
) -> tuple[MprojDecodedMetadataEvent, ...]:
    """Decode one complete stream using the runtime's v15 state machine.

    Mproj varints store seven payload bits per byte and set bit 7 on the final
    byte.  Deltas are signed and update the native offset in four-byte units.
    Opcodes 0x60..0xbf mutate persistent decoder state without emitting an
    event; keeping that state is required to interpret later fault points.
    """

    if initial_cache_instruction_offset < 0 or initial_cache_instruction_offset % 4:
        raise MprojCacheError("MPROJ_FAULT_METADATA_INITIAL_CODE: invalid offset")
    if not 0 <= initial_guest_pc <= 0xFFFF_FFFF:
        raise MprojCacheError("MPROJ_FAULT_METADATA_INITIAL_PC: invalid guest PC")
    if len(initial_return_state) != 34:
        raise MprojCacheError("MPROJ_FAULT_METADATA_INITIAL_STATE: expected 34 bytes")

    cursor = 0
    cache_offset = initial_cache_instruction_offset
    guest_pc = initial_guest_pc
    state_code = initial_state_code
    state_aux = initial_state_aux
    return_state = bytearray(initial_return_state)
    adjust_register: int | None = None
    adjust_offset = 0
    events: list[MprojDecodedMetadataEvent] = []

    def read_byte(context: str) -> int:
        nonlocal cursor
        if cursor >= len(data):
            raise MprojCacheError(f"MPROJ_FAULT_METADATA_TRUNCATED: {context}")
        value = data[cursor]
        cursor += 1
        return value

    def read_signed_delta(context: str) -> int:
        value = 0
        shift = 0
        while True:
            byte = read_byte(context)
            # This is the exact 32-bit bound enforced by metadata_decode_next.
            if shift >= 25 and byte < 0x80:
                raise MprojCacheError("MPROJ_FAULT_METADATA_VARINT: overlong delta")
            value = (value | ((byte & 0x7F) << shift)) & 0xFFFF_FFFF
            shift += 7
            if byte & 0x80:
                sign = 1 << (shift - 1)
                value = ((value ^ sign) - sign) & 0xFFFF_FFFF
                return value - 0x1_0000_0000 if value & 0x8000_0000 else value

    while True:
        encoded_offset = cursor
        opcode = read_byte("opcode")
        opcode_class = opcode >> 5
        if opcode_class == 0:
            if opcode == 0:
                if cursor != len(data):
                    raise MprojCacheError(
                        "MPROJ_FAULT_METADATA_TRAILING_DATA: bytes follow terminator"
                    )
                return tuple(events)
            if opcode != 1:
                raise MprojCacheError("MPROJ_FAULT_METADATA_OPCODE: reserved special")
            cache_offset = (
                cache_offset + read_signed_delta("return target code delta") * 4
            ) & 0xFFFF_FFFC
            guest_pc = (
                guest_pc + read_signed_delta("return target guest delta")
            ) & 0xFFFF_FFFF
            state_code = 0
            state_aux = 0
            # metadata_decode_next resets the encoded return-state vector here.
            return_state[:] = bytes.fromhex(
                "00000000000000000000000000000000000000000000000000000000000000000100"
            )
            events.append(
                MprojDecodedMetadataEvent(
                    "return_target",
                    encoded_offset,
                    cache_offset,
                    guest_pc,
                    return_state=bytes(return_state),
                )
            )
            continue
        if opcode_class == 1:
            raise MprojCacheError("MPROJ_FAULT_METADATA_OPCODE: reserved class")
        if opcode_class == 2:
            cache_offset = (
                cache_offset + read_signed_delta("restart code delta") * 4
            ) & 0xFFFF_FFFC
            events.append(
                MprojDecodedMetadataEvent(
                    "restart_sequence",
                    encoded_offset,
                    cache_offset,
                    guest_pc,
                    restart_sequence_length=(opcode & 0xF) * 4,
                    is_ras_pop=bool(opcode & 0x10),
                    return_state=bytes(return_state),
                )
            )
            continue
        if opcode_class == 3:
            raw_register = opcode & 0x1F
            adjust_register = raw_register
            adjust_offset = read_signed_delta("adjustment offset")
            continue
        if opcode_class == 4:
            slot = opcode & 0x1F
            value = read_byte("return-state value")
            if value & 0x80:
                raise MprojCacheError(
                    "MPROJ_FAULT_METADATA_RETURN_STATE: negative slot value"
                )
            return_state[slot] = value | 0x80
            continue
        if opcode_class == 5:
            return_state[opcode & 0x1F] = 0
            continue

        instruction_units = 1 if opcode & 1 else 2
        instruction_state_bit = (opcode >> 1) & 1
        state_code = (opcode >> 2) & 0x7
        state_aux = read_byte("extended instruction state") if opcode >= 0xE0 else 0
        cache_offset = (
            cache_offset + read_signed_delta("fault code delta") * 4
        ) & 0xFFFF_FFFC
        guest_pc = (
            guest_pc + read_signed_delta("fault guest delta")
        ) & 0xFFFF_FFFF
        events.append(
            MprojDecodedMetadataEvent(
                "fault_point",
                encoded_offset,
                cache_offset,
                guest_pc,
                adjust_register=adjust_register,
                adjust_offset=adjust_offset,
                instruction_units=instruction_units,
                instruction_state_bit=instruction_state_bit,
                instruction_state_code=state_code,
                instruction_state_aux=state_aux,
                return_state=bytes(return_state),
            )
        )


def analyze_mproj_fault_metadata(
    *, cache: MprojCache, source_path: Path
) -> MprojFaultMetadataEvidence:
    """Decode and structurally prove every active fragment's metadata stream."""

    try:
        import capstone
    except ImportError as error:  # pragma: no cover - project dependency
        raise MprojCacheError("MPROJ_FAULT_METADATA_BACKEND: capstone is required") from error

    source = source_path.resolve()
    _validate_cache_source_identity(cache, source)
    source_sha256 = sha256_file(source)
    executable_ranges = _source_executable_ranges(
        source, mapping_base=cache.source_mapping_base
    )
    active = sorted(set(cache.fragment_hash_slots) - {_EMPTY_SLOT})
    applications: dict[int, list[int]] = defaultdict(list)
    for index, fragment in enumerate(cache.fragments):
        if fragment.metadata_owner_index is not None:
            applications[fragment.metadata_owner_index].append(index)

    decoder = capstone.Cs(capstone.CS_ARCH_ARM64, capstone.CS_MODE_LITTLE_ENDIAN)
    decoder.detail = True
    decoder.skipdata = False
    stream_results: dict[int, dict[str, Any]] = {}
    for owner_index in sorted({cache.fragments[index].metadata_owner_index for index in active}):
        if owner_index is None:  # pragma: no cover - excluded by the set above
            continue
        owner = cache.fragments[owner_index]
        events = decode_mproj_metadata_stream(
            owner.metadata,
            initial_cache_instruction_offset=owner.code_offset_instructions * 4,
            initial_guest_pc=owner.guest_id,
            initial_state_code=owner.metadata_initial_state_code,
            initial_state_aux=owner.metadata_initial_aux,
            initial_return_state=cache.binding_profiles[owner.bindings_index].raw[:34],
        )
        app_indices = applications[owner_index]
        spans = [
            (
                index,
                cache.fragments[index].code_offset_instructions * 4,
                cache.fragments[index].code_offset_instructions * 4
                + len(cache.fragments[index].code),
            )
            for index in app_indices
        ]
        by_fragment: dict[int, dict[str, list[int]]] = {
            index: {
                "fault_point": [],
                "restart_sequence": [],
                "return_target": [],
            }
            for index in app_indices
        }
        for event in events:
            guest_address = event.guest_pc & ~1
            if not any(start <= guest_address < end for start, end in executable_ranges):
                raise MprojCacheError(
                    "MPROJ_FAULT_METADATA_GUEST_PC: event is outside executable source"
                )
            if guest_address % 2:
                raise MprojCacheError(
                    "MPROJ_FAULT_METADATA_GUEST_PC: event is not halfword-aligned"
                )
            matching = [
                index for index, start, end in spans
                if start <= event.cache_instruction_offset < end
            ]
            if not matching:
                raise MprojCacheError(
                    "MPROJ_FAULT_METADATA_CODE_BINDING: event is outside owner applications"
                )
            instruction = next(
                decoder.disasm(
                    cache.code_image[
                        event.cache_instruction_offset:event.cache_instruction_offset + 4
                    ],
                    event.cache_instruction_offset,
                ),
                None,
            )
            if instruction is None or instruction.size != 4:
                raise MprojCacheError(
                    "MPROJ_FAULT_METADATA_CODE_BOUNDARY: event is not an instruction"
                )
            if event.kind == "fault_point" and not any(
                operand.type == capstone.CS_OP_MEM for operand in instruction.operands
            ):
                raise MprojCacheError(
                    "MPROJ_FAULT_METADATA_FAULT_OPCODE: point is not a memory instruction"
                )
            if event.adjust_register is not None and not 0 <= event.adjust_register <= 14:
                raise MprojCacheError(
                    "MPROJ_FAULT_METADATA_ADJUST_REGISTER: expected r0-r14"
                )
            for index in matching:
                start = cache.fragments[index].code_offset_instructions * 4
                by_fragment[index][event.kind].append(
                    event.cache_instruction_offset - start
                )
        event_records = [event.as_record() for event in events]
        stream_body = {
            "backend_version": MPROJ_FAULT_METADATA_BACKEND_VERSION,
            "cache_sha256": cache.sha256,
            "source_sha256": source_sha256,
            "metadata_owner_fragment": owner_index,
            "metadata_sha256": hashlib.sha256(owner.metadata).hexdigest(),
            "metadata_size": len(owner.metadata),
            "application_fragment_indices_digest": stable_digest(app_indices),
            "event_records_digest": stable_digest(event_records),
            "event_counts": dict(sorted(Counter(event.kind for event in events).items())),
        }
        stream_results[owner_index] = {
            "stream_id": stable_digest(stream_body),
            "body": stream_body,
            "by_fragment": by_fragment,
        }

    records: list[dict[str, Any]] = []
    for fragment_index in active:
        fragment = cache.fragments[fragment_index]
        owner_index = fragment.metadata_owner_index
        if owner_index is None:
            raise MprojCacheError("MPROJ_FAULT_METADATA_OWNER: active fragment has no stream")
        result = stream_results[owner_index]
        kinds = result["by_fragment"][fragment_index]
        body = {
            "schema_version": MPROJ_FAULT_METADATA_SCHEMA_VERSION,
            "backend_version": MPROJ_FAULT_METADATA_BACKEND_VERSION,
            "cache_sha256": cache.sha256,
            "source_sha256": source_sha256,
            "fragment_index": fragment_index,
            "code_sha256": hashlib.sha256(fragment.code).hexdigest(),
            "metadata_owner_fragment": owner_index,
            "metadata_sha256": hashlib.sha256(fragment.metadata).hexdigest(),
            "metadata_stream_id": result["stream_id"],
            "status": "decoded",
            "reason_code": "MPROJ_FAULT_METADATA_STREAM_EXACT",
            "fault_instruction_offsets": sorted(set(kinds["fault_point"])),
            "restart_instruction_offsets": sorted(set(kinds["restart_sequence"])),
            "return_target_instruction_offsets": sorted(set(kinds["return_target"])),
        }
        records.append({**body, "metadata_record_id": stable_digest(body)})

    report_body = {
        "schema_version": MPROJ_FAULT_METADATA_SCHEMA_VERSION,
        "backend_version": MPROJ_FAULT_METADATA_BACKEND_VERSION,
        "cache_sha256": cache.sha256,
        "source_sha256": source_sha256,
        "active_fragment_records": len(active),
        "decoded_fragment_records": len(records),
        "metadata_owner_streams": len(stream_results),
        "event_counts": dict(
            sorted(
                sum(
                    (Counter(value["body"]["event_counts"]) for value in stream_results.values()),
                    Counter(),
                ).items()
            )
        ),
        "record_ids_digest": stable_digest(
            [record["metadata_record_id"] for record in records]
        ),
        "all_active_fragments_accounted": len(records) == len(active),
        "policy": {
            "byte_parse_alone_is_promotion": False,
            "aarch64_instruction_boundaries_verified": True,
            "fault_points_are_memory_instructions": True,
            "guest_pcs_are_executable_source_addresses": True,
            "owner_back_references_resolved": True,
        },
    }
    return MprojFaultMetadataEvidence(
        tuple(records), {**report_body, "metadata_report_id": stable_digest(report_body)}
    )


def _source_executable_ranges(
    source_path: Path, *, mapping_base: int
) -> tuple[tuple[int, int], ...]:
    try:
        from elftools.elf.elffile import ELFFile
    except ImportError as error:  # pragma: no cover - project dependency
        raise MprojCacheError(
            "MPROJ_FAULT_METADATA_BACKEND: pyelftools is required"
        ) from error

    with source_path.open("rb") as stream:
        elf = ELFFile(stream)
        ranges = tuple(
            sorted(
                (
                    mapping_base + int(segment["p_vaddr"]),
                    mapping_base
                    + int(segment["p_vaddr"])
                    + int(segment["p_memsz"]),
                )
                for segment in elf.iter_segments()
                if segment["p_type"] == "PT_LOAD"
                and int(segment["p_flags"]) & 1
                and int(segment["p_memsz"]) > 0
            )
        )
    if not ranges:
        raise MprojCacheError(
            "MPROJ_FAULT_METADATA_GUEST_PC: source has no executable mapping"
        )
    return ranges

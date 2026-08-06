"""Decoded Mproj register-binding profiles and boundary materialization."""

from __future__ import annotations

import hashlib
import struct
from dataclasses import dataclass
from enum import Enum
from typing import Any, Iterable

from .io import stable_digest
from .mproj_bridge import MprojBindingProfile, MprojCache, MprojCacheError

MPROJ_BINDING_SCHEMA_VERSION = 1
MPROJ_VECTOR_IMAGE_SIZE = 256


class MprojVectorView(str, Enum):
    S = "s"
    D = "d"
    Q = "q"


@dataclass(frozen=True, slots=True)
class MprojVectorBinding:
    host_register: int
    guest_view: MprojVectorView
    guest_index: int
    dirty: bool

    @property
    def byte_size(self) -> int:
        return {
            MprojVectorView.S: 4,
            MprojVectorView.D: 8,
            MprojVectorView.Q: 16,
        }[self.guest_view]

    @property
    def guest_byte_offset(self) -> int:
        return self.guest_index * self.byte_size

    def as_record(self) -> dict[str, Any]:
        return {
            "host_register": f"v{self.host_register}",
            "guest_register": f"{self.guest_view.value}{self.guest_index}",
            "guest_byte_offset": self.guest_byte_offset,
            "byte_size": self.byte_size,
            "dirty": self.dirty,
        }


@dataclass(frozen=True, slots=True)
class MprojDecodedBindingProfile:
    index: int
    raw_sha256: str
    vector_bindings: tuple[MprojVectorBinding, ...]
    format_word: int
    status_word: int
    liveness_words: tuple[int, int]
    profile_id: str

    def as_record(self) -> dict[str, Any]:
        return {
            "schema_version": MPROJ_BINDING_SCHEMA_VERSION,
            "index": self.index,
            "raw_sha256": self.raw_sha256,
            "vector_bindings": [item.as_record() for item in self.vector_bindings],
            "format_word": f"0x{self.format_word:08x}",
            "status_word": f"0x{self.status_word:08x}",
            "liveness_words": [
                f"0x{value:08x}" for value in self.liveness_words
            ],
            "fixed_gpr_layout": {
                "r0_r12": "w0_w12",
                "r13_guest_sp": "w13_x13",
                "r14_guest_lr": "w14",
                "r15_guest_pc_and_state": "w15",
                "guest_pc_bookkeeping": "w28",
                "runtime_ras_pointer": "x29",
                "native_return": "x30",
            },
            "profile_id": self.profile_id,
        }

    def materialize_vectors(self, guest_image: bytes) -> tuple[int, ...]:
        _validate_guest_vector_image(guest_image)
        host = [0] * 32
        for binding in self.vector_bindings:
            start = binding.guest_byte_offset
            end = start + binding.byte_size
            host[binding.host_register] = int.from_bytes(
                guest_image[start:end], "little"
            )
        return tuple(host)

    def capture_vectors(
        self, guest_image: bytes, host_vectors: Iterable[int]
    ) -> bytes:
        _validate_guest_vector_image(guest_image)
        values = tuple(host_vectors)
        if len(values) != 32:
            raise MprojCacheError(
                "MPROJ_BINDING_VECTOR_STATE: expected 32 host vector registers"
            )
        result = bytearray(guest_image)
        written: list[tuple[int, int]] = []
        for binding in self.vector_bindings:
            if not binding.dirty:
                continue
            start = binding.guest_byte_offset
            end = start + binding.byte_size
            if any(not (end <= left or right <= start) for left, right in written):
                raise MprojCacheError(
                    "MPROJ_BINDING_DIRTY_ALIAS: dirty guest vector bindings overlap"
                )
            value = values[binding.host_register]
            if value < 0 or value >= 1 << (binding.byte_size * 8):
                raise MprojCacheError(
                    "MPROJ_BINDING_VECTOR_STATE: host vector value exceeds its view"
                )
            result[start:end] = value.to_bytes(binding.byte_size, "little")
            written.append((start, end))
        return bytes(result)


@dataclass(frozen=True, slots=True)
class MprojBindingOffsetEvidence:
    """One generic AArch64 vector transfer corroborating a decoded binding."""

    fragment_index: int
    bindings_index: int
    cache_instruction_offset: int
    instruction_id: int
    mnemonic: str
    host_register: int
    guest_view: MprojVectorView
    guest_index: int
    observed_byte_offset: int
    expected_byte_offset: int
    byte_size: int

    def as_record(self) -> dict[str, Any]:
        return {
            "fragment_index": self.fragment_index,
            "bindings_index": self.bindings_index,
            "cache_instruction_offset": self.cache_instruction_offset,
            "instruction_id": self.instruction_id,
            "mnemonic": self.mnemonic,
            "host_register": f"v{self.host_register}",
            "guest_register": f"{self.guest_view.value}{self.guest_index}",
            "observed_byte_offset": self.observed_byte_offset,
            "expected_byte_offset": self.expected_byte_offset,
            "byte_size": self.byte_size,
        }


def decode_mproj_binding_profile(
    profile: MprojBindingProfile, *, index: int
) -> MprojDecodedBindingProfile:
    """Decode the observed 32 vector bindings plus exact control/liveness words.

    Each of the first 32 bytes names the guest S/D/Q view resident in the
    corresponding AArch64 V register. Bit 7 marks the authoritative dirty copy;
    bits 6:5 select S/D/Q and bits 4:0 select the guest register. Zero means the
    canonical runtime vector image owns the value.
    """

    raw = profile.raw
    if len(raw) != 48:
        raise MprojCacheError(
            "MPROJ_BINDING_SIZE: binding profile must contain 48 bytes"
        )
    bindings: list[MprojVectorBinding] = []
    dirty_ranges: list[tuple[int, int]] = []
    for host_register, encoded in enumerate(raw[:32]):
        if encoded == 0:
            continue
        dirty = bool(encoded & 0x80)
        payload = encoded & 0x7F
        kind = payload & 0x60
        guest_index = payload & 0x1F
        if kind == 0x20:
            view = MprojVectorView.S
            limit = 32
        elif kind == 0x40:
            view = MprojVectorView.D
            limit = 32
        elif kind == 0x60:
            view = MprojVectorView.Q
            limit = 16
        else:
            raise MprojCacheError(
                "MPROJ_BINDING_VECTOR_ENCODING: unknown guest vector view"
            )
        if guest_index >= limit:
            raise MprojCacheError(
                "MPROJ_BINDING_VECTOR_ENCODING: guest vector index is out of range"
            )
        binding = MprojVectorBinding(
            host_register=host_register,
            guest_view=view,
            guest_index=guest_index,
            dirty=dirty,
        )
        if dirty:
            start = binding.guest_byte_offset
            end = start + binding.byte_size
            if any(not (end <= left or right <= start) for left, right in dirty_ranges):
                raise MprojCacheError(
                    "MPROJ_BINDING_DIRTY_ALIAS: dirty guest vector bindings overlap"
                )
            dirty_ranges.append((start, end))
        bindings.append(binding)
    format_word, status_word, live_low, live_high = struct.unpack_from(
        "<IIII", raw, 32
    )
    if format_word not in {1, 2}:
        raise MprojCacheError(
            "MPROJ_BINDING_FORMAT: unsupported binding profile format word"
        )
    body = {
        "schema_version": MPROJ_BINDING_SCHEMA_VERSION,
        "index": index,
        "raw_sha256": hashlib.sha256(raw).hexdigest(),
        "vector_bindings": [item.as_record() for item in bindings],
        "format_word": format_word,
        "status_word": status_word,
        "liveness_words": [live_low, live_high],
        "fixed_gpr_layout": "r0-r15=w0-w15; guest-pc=w28; ras=x29; native-return=x30",
    }
    return MprojDecodedBindingProfile(
        index=index,
        raw_sha256=body["raw_sha256"],
        vector_bindings=tuple(bindings),
        format_word=format_word,
        status_word=status_word,
        liveness_words=(live_low, live_high),
        profile_id=stable_digest(body),
    )


def decode_all_mproj_binding_profiles(
    profiles: tuple[MprojBindingProfile, ...],
) -> tuple[MprojDecodedBindingProfile, ...]:
    return tuple(
        decode_mproj_binding_profile(profile, index=index)
        for index, profile in enumerate(profiles)
    )


def binding_decoder_manifest(
    profiles: tuple[MprojDecodedBindingProfile, ...],
) -> dict[str, Any]:
    raw_hashes = [item.raw_sha256 for item in profiles]
    body = {
        "schema_version": MPROJ_BINDING_SCHEMA_VERSION,
        "profiles": len(profiles),
        "profile_ids_digest": stable_digest([item.profile_id for item in profiles]),
        "ordered_raw_profile_sha256s_digest": stable_digest(raw_hashes),
        "unique_raw_profile_sha256s": len(set(raw_hashes)),
        "vector_encoding": {
            "host_slots": "v0-v31",
            "zero": "canonical_runtime_vector_image",
            "bit_7": "dirty_authoritative_copy",
            "bits_6_5": {"1": "S", "2": "D", "3": "Q"},
            "bits_4_0": "guest_register_index",
            "canonical_image_bytes": MPROJ_VECTOR_IMAGE_SIZE,
        },
        "fixed_gpr_layout": True,
        "dirty_aliases_rejected": True,
        "control_and_liveness_words_preserved_exactly": True,
    }
    return {**body, "manifest_id": stable_digest(body)}


def collect_mproj_binding_offset_evidence(
    cache: MprojCache,
) -> tuple[MprojBindingOffsetEvidence, ...]:
    """Find instruction-independent evidence for canonical vector offsets.

    The native stack is the observed 256-byte canonical vector image at Mproj
    fragment boundaries.  Capstone operands, rather than mnemonic names, are
    used to recognize scalar S/D/Q transfers.  Only transfers whose complete
    operand shape agrees with the decoded profile are admitted as evidence;
    unrelated guest-memory vector operations and transient allocator state are
    deliberately ignored.
    """

    try:
        import capstone
    except ImportError as error:  # pragma: no cover - project dependency
        raise MprojCacheError(
            "MPROJ_BINDING_BACKEND: capstone is required for offset evidence"
        ) from error

    profiles = decode_all_mproj_binding_profiles(cache.binding_profiles)
    decoder = capstone.Cs(
        capstone.CS_ARCH_ARM64, capstone.CS_MODE_LITTLE_ENDIAN
    )
    decoder.detail = True
    active_indices = sorted(
        value
        for value in set(cache.fragment_hash_slots)
        if value != 0xFFFF_FFFF
    )
    result: list[MprojBindingOffsetEvidence] = []
    view_sizes = {"s": 4, "d": 8, "q": 16}
    for fragment_index in active_indices:
        fragment = cache.fragments[fragment_index]
        profile = profiles[fragment.bindings_index]
        by_host = {
            binding.host_register: binding
            for binding in profile.vector_bindings
        }
        fragment_start = fragment.code_offset_instructions * 4
        for instruction in decoder.disasm(fragment.code, fragment_start):
            memory_operands = [
                operand
                for operand in instruction.operands
                if operand.type == capstone.CS_OP_MEM
            ]
            if len(memory_operands) != 1:
                continue
            memory = memory_operands[0].mem
            if (
                instruction.reg_name(memory.base) != "sp"
                or memory.index
                or memory.disp < 0
            ):
                continue
            vector_operands: list[tuple[MprojVectorView, int]] = []
            for operand in instruction.operands:
                if operand.type != capstone.CS_OP_REG:
                    continue
                register_name = instruction.reg_name(operand.reg)
                if (
                    len(register_name) < 2
                    or register_name[0] not in view_sizes
                    or not register_name[1:].isdigit()
                ):
                    continue
                vector_operands.append(
                    (MprojVectorView(register_name[0]), int(register_name[1:]))
                )
            for position, (observed_view, host_register) in enumerate(
                vector_operands
            ):
                binding = by_host.get(host_register)
                if binding is None or binding.guest_view is not observed_view:
                    continue
                observed_offset = (
                    int(memory.disp) + position * view_sizes[observed_view.value]
                )
                if observed_offset != binding.guest_byte_offset:
                    continue
                result.append(
                    MprojBindingOffsetEvidence(
                        fragment_index=fragment_index,
                        bindings_index=fragment.bindings_index,
                        cache_instruction_offset=instruction.address,
                        instruction_id=instruction.id,
                        mnemonic=instruction.mnemonic.lower(),
                        host_register=host_register,
                        guest_view=binding.guest_view,
                        guest_index=binding.guest_index,
                        observed_byte_offset=observed_offset,
                        expected_byte_offset=binding.guest_byte_offset,
                        byte_size=binding.byte_size,
                    )
                )
    return tuple(result)


def _validate_guest_vector_image(value: bytes) -> None:
    if len(value) != MPROJ_VECTOR_IMAGE_SIZE:
        raise MprojCacheError(
            f"MPROJ_BINDING_VECTOR_STATE: expected {MPROJ_VECTOR_IMAGE_SIZE} bytes"
        )

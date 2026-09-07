"""Identity-bound internal entry anchors for Mproj verification units.

An anchor is stronger than a guest-PC marker.  It binds an exact source key to
an exact cache instruction and describes how the complete architectural input
is independently materialized at that native instruction.  The v1 contract is
deliberately narrow: fixed Mproj GPRs, direct guest NZCV/FPSCR state, the
runtime context/RAS convention, and the exact vector allocation snapshot
carried by Mproj's v15 signal/fault metadata.
"""

from __future__ import annotations

import hashlib
from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from typing import Any

from .io import stable_digest
from .mproj_bindings import MprojDecodedBindingProfile, decode_mproj_binding_profile
from .mproj_bridge import MprojBindingProfile, MprojCache, MprojCacheError
from .mproj_dispatcher import MprojDispatchKey


MPROJ_BLOCK_ANCHOR_SCHEMA_VERSION = 1
MPROJ_BLOCK_ANCHOR_VERSION = "mx64-v15-complete-internal-entry-v1"
MPROJ_BLOCK_ANCHOR_LIVE_STATE = (
    "bounded_memory",
    "cpsr",
    "fpscr",
    "guest_stack",
    "r0-r14",
    "runtime_context",
    "runtime_ras",
    "thread_state",
    "vector_image",
)
_SUPPORTED_PROVENANCE = frozenset({"fault_point", "return_target"})


def mproj_unit_entry_anchor_claim_matches(unit: Any, anchor: Any) -> bool:
    """Validate the identity-bound structural claim for one unit entry.

    A derived guard entry may begin before its metadata anchor. Runtime code
    must still re-decode and validate the native guard before execution.
    """
    anchor_ids = {item.entry_anchor_id for item in unit.entry_cutpoints}
    if len(anchor_ids) != 1 or None in anchor_ids or anchor.anchor_id not in anchor_ids:
        return False
    derived = unit.pairing_proof.get("derived_native_guard_entry")
    offset_matches = anchor.cache_code_offset == unit.cache_start
    if not offset_matches and isinstance(derived, Mapping):
        try:
            target = int(derived.get("target_code_offset", -1))
            offset_matches = (
                int(derived.get("guard_instruction_offset", -1))
                == unit.cache_start
                and int(derived.get("anchor_cache_offset", -1))
                == anchor.cache_code_offset
                and target > unit.cache_start
                and target <= unit.cache_end
                and int(derived.get("unit_exit_offset", target))
                == unit.cache_end
            )
        except (TypeError, ValueError):
            return False
    return (
        offset_matches
        and anchor.owner_record_id == unit.owner_record_id
        and anchor.owner_fragment_index == unit.owner_fragment_index
        and anchor.binding_profile_id == unit.binding_profile_id
        and anchor.live_state == unit.live_in
        and {item.key for item in unit.entry_cutpoints} == {anchor.key}
    )


@dataclass(frozen=True, slots=True)
class MprojBlockAnchor:
    cache_sha256: str
    source_sha256: str
    runtime_sha256: str
    owner_record_id: str
    owner_fragment_index: int
    key: MprojDispatchKey
    cache_code_offset: int
    cache_instruction_sha256: str
    metadata_owner_fragment_index: int
    metadata_sha256: str
    metadata_event_id: str
    metadata_event_kind: str
    metadata_return_state: bytes
    entry_binding_profile: bytes
    binding_profile_id: str
    guest_pc_bookkeeping: int
    live_state: tuple[str, ...]
    materialization: dict[str, Any]
    anchor_id: str

    @classmethod
    def create(
        cls,
        *,
        cache_sha256: str,
        source_sha256: str,
        runtime_sha256: str,
        owner_record_id: str,
        owner_fragment_index: int,
        key: MprojDispatchKey,
        cache_code_offset: int,
        cache_instruction_sha256: str,
        metadata_owner_fragment_index: int,
        metadata_sha256: str,
        metadata_event_id: str,
        metadata_event_kind: str,
        metadata_return_state: bytes,
        entry_binding_profile: bytes,
        guest_pc_bookkeeping: int,
        live_state: Iterable[str] = MPROJ_BLOCK_ANCHOR_LIVE_STATE,
    ) -> "MprojBlockAnchor":
        for name, value in (
            ("cache", cache_sha256),
            ("source", source_sha256),
            ("runtime", runtime_sha256),
            ("owner record", owner_record_id),
            ("cache instruction", cache_instruction_sha256),
            ("metadata", metadata_sha256),
            ("metadata event", metadata_event_id),
        ):
            _sha256(name, value)
        if owner_fragment_index < 0 or metadata_owner_fragment_index < 0:
            raise MprojCacheError("MPROJ_BLOCK_ANCHOR_OWNER: invalid fragment index")
        if cache_code_offset < 0 or cache_code_offset % 4:
            raise MprojCacheError("MPROJ_BLOCK_ANCHOR_CACHE: invalid instruction offset")
        if metadata_event_kind not in _SUPPORTED_PROVENANCE:
            raise MprojCacheError("MPROJ_BLOCK_ANCHOR_METADATA: unsupported event kind")
        snapshot = bytes(metadata_return_state)
        if len(snapshot) != 34:
            raise MprojCacheError(
                "MPROJ_BLOCK_ANCHOR_VECTOR: metadata snapshot must be 34 bytes"
            )
        _validate_vector_snapshot(snapshot)
        binding_raw = bytes(entry_binding_profile)
        if len(binding_raw) != 48 or binding_raw[:34] != snapshot:
            raise MprojCacheError(
                "MPROJ_BLOCK_ANCHOR_VECTOR: binding profile disagrees with metadata"
            )
        decoded_profile = decode_mproj_binding_profile(
            MprojBindingProfile(binding_raw), index=key.bindings_index
        )
        if not 0 <= guest_pc_bookkeeping < 0x1_0000_0000:
            raise MprojCacheError("MPROJ_BLOCK_ANCHOR_PC: bookkeeping is outside ARM32")
        live = tuple(sorted(set(str(value) for value in live_state)))
        if live != tuple(sorted(MPROJ_BLOCK_ANCHOR_LIVE_STATE)):
            raise MprojCacheError(
                "MPROJ_BLOCK_ANCHOR_LIVE_STATE: complete boundary state is required"
            )
        materialization = {
            "gpr": "guest_r0_r14_to_w0_w14_and_guest_id_to_w15",
            "nzcv": "guest_cpsr_nzcv_to_aarch64_pstate",
            "fpscr": "guest_fpscr_to_x21_fpcr_fpsr",
            "vectors": "metadata_return_state_to_host_v_registers",
            "guest_pc_bookkeeping": "metadata_owner_affine_w28",
            "runtime_context": "bounded_x20_x24_x27_regions",
            "runtime_ras": "bounded_x29_contract",
            "native_return": "x30_sentinel",
            "cache_generated_state_injected_into_source": False,
        }
        body = _anchor_body(
            cache_sha256=cache_sha256,
            source_sha256=source_sha256,
            runtime_sha256=runtime_sha256,
            owner_record_id=owner_record_id,
            owner_fragment_index=owner_fragment_index,
            key=key,
            cache_code_offset=cache_code_offset,
            cache_instruction_sha256=cache_instruction_sha256,
            metadata_owner_fragment_index=metadata_owner_fragment_index,
            metadata_sha256=metadata_sha256,
            metadata_event_id=metadata_event_id,
            metadata_event_kind=metadata_event_kind,
            metadata_return_state=snapshot,
            entry_binding_profile=binding_raw,
            binding_profile_id=decoded_profile.profile_id,
            guest_pc_bookkeeping=guest_pc_bookkeeping,
            live_state=live,
            materialization=materialization,
        )
        return cls(
            cache_sha256=cache_sha256,
            source_sha256=source_sha256,
            runtime_sha256=runtime_sha256,
            owner_record_id=owner_record_id,
            owner_fragment_index=owner_fragment_index,
            key=key,
            cache_code_offset=cache_code_offset,
            cache_instruction_sha256=cache_instruction_sha256,
            metadata_owner_fragment_index=metadata_owner_fragment_index,
            metadata_sha256=metadata_sha256,
            metadata_event_id=metadata_event_id,
            metadata_event_kind=metadata_event_kind,
            metadata_return_state=snapshot,
            entry_binding_profile=binding_raw,
            binding_profile_id=decoded_profile.profile_id,
            guest_pc_bookkeeping=guest_pc_bookkeeping,
            live_state=live,
            materialization=materialization,
            anchor_id=stable_digest(body),
        )

    def validate_identity(self) -> None:
        rebuilt = self.create(
            cache_sha256=self.cache_sha256,
            source_sha256=self.source_sha256,
            runtime_sha256=self.runtime_sha256,
            owner_record_id=self.owner_record_id,
            owner_fragment_index=self.owner_fragment_index,
            key=self.key,
            cache_code_offset=self.cache_code_offset,
            cache_instruction_sha256=self.cache_instruction_sha256,
            metadata_owner_fragment_index=self.metadata_owner_fragment_index,
            metadata_sha256=self.metadata_sha256,
            metadata_event_id=self.metadata_event_id,
            metadata_event_kind=self.metadata_event_kind,
            metadata_return_state=self.metadata_return_state,
            entry_binding_profile=self.entry_binding_profile,
            guest_pc_bookkeeping=self.guest_pc_bookkeeping,
            live_state=self.live_state,
        )
        if rebuilt != self:
            raise MprojCacheError("MPROJ_BLOCK_ANCHOR_IDENTITY: anchor is stale")

    def validate_cache(self, cache: MprojCache) -> None:
        self.validate_identity()
        if self.cache_sha256 != cache.sha256 or not 0 <= self.owner_fragment_index < len(
            cache.fragments
        ):
            raise MprojCacheError("MPROJ_BLOCK_ANCHOR_CACHE: artifact identity differs")
        fragment = cache.fragments[self.owner_fragment_index]
        start = fragment.code_offset_instructions * 4
        end = start + len(fragment.code)
        instruction = cache.code_image[
            self.cache_code_offset:self.cache_code_offset + 4
        ]
        owner = fragment.metadata_owner_index
        if (
            not start < self.cache_code_offset < end
            or len(instruction) != 4
            or hashlib.sha256(instruction).hexdigest()
            != self.cache_instruction_sha256
            or owner != self.metadata_owner_fragment_index
            or hashlib.sha256(fragment.metadata).hexdigest() != self.metadata_sha256
        ):
            raise MprojCacheError("MPROJ_BLOCK_ANCHOR_CACHE: anchored bytes differ")

    def materialize_vectors(self, guest_image: bytes) -> tuple[int, ...]:
        if len(guest_image) != 256:
            raise MprojCacheError("MPROJ_BLOCK_ANCHOR_VECTOR: expected 256-byte image")
        host = [0] * 32
        for item in _decoded_vector_mapping(self.metadata_return_state):
            start = item[2]
            size = item[3]
            host[item[0]] = int.from_bytes(guest_image[start:start + size], "little")
        return tuple(host)

    def decoded_binding_profile(self) -> MprojDecodedBindingProfile:
        profile = decode_mproj_binding_profile(
            MprojBindingProfile(self.entry_binding_profile),
            index=self.key.bindings_index,
        )
        if profile.profile_id != self.binding_profile_id:
            raise MprojCacheError("MPROJ_BLOCK_ANCHOR_VECTOR: binding identity is stale")
        return profile

    def as_record(self) -> dict[str, Any]:
        return {
            **_anchor_body(
                cache_sha256=self.cache_sha256,
                source_sha256=self.source_sha256,
                runtime_sha256=self.runtime_sha256,
                owner_record_id=self.owner_record_id,
                owner_fragment_index=self.owner_fragment_index,
                key=self.key,
                cache_code_offset=self.cache_code_offset,
                cache_instruction_sha256=self.cache_instruction_sha256,
                metadata_owner_fragment_index=self.metadata_owner_fragment_index,
                metadata_sha256=self.metadata_sha256,
                metadata_event_id=self.metadata_event_id,
                metadata_event_kind=self.metadata_event_kind,
                metadata_return_state=self.metadata_return_state,
                entry_binding_profile=self.entry_binding_profile,
                binding_profile_id=self.binding_profile_id,
                guest_pc_bookkeeping=self.guest_pc_bookkeeping,
                live_state=self.live_state,
                materialization=self.materialization,
            ),
            "anchor_id": self.anchor_id,
        }

    @classmethod
    def from_record(cls, record: Mapping[str, Any]) -> "MprojBlockAnchor":
        try:
            value = cls.create(
                cache_sha256=str(record["cache_sha256"]),
                source_sha256=str(record["source_sha256"]),
                runtime_sha256=str(record["runtime_sha256"]),
                owner_record_id=str(record["owner_record_id"]),
                owner_fragment_index=int(record["owner_fragment_index"]),
                key=MprojDispatchKey.create(
                    guest_pc=int(str(record["key"]["guest_pc"]), 0),
                    isa_state=str(record["key"]["isa_state"]),
                    bindings_index=int(record["key"]["bindings_index"]),
                ),
                cache_code_offset=int(record["cache_code_offset"]),
                cache_instruction_sha256=str(record["cache_instruction_sha256"]),
                metadata_owner_fragment_index=int(
                    record["metadata_owner_fragment_index"]
                ),
                metadata_sha256=str(record["metadata_sha256"]),
                metadata_event_id=str(record["metadata_event_id"]),
                metadata_event_kind=str(record["metadata_event_kind"]),
                metadata_return_state=bytes.fromhex(
                    str(record["metadata_return_state_hex"])
                ),
                entry_binding_profile=bytes.fromhex(
                    str(record["entry_binding_profile_hex"])
                ),
                guest_pc_bookkeeping=int(str(record["guest_pc_bookkeeping"]), 0),
                live_state=record["live_state"],
            )
        except (KeyError, TypeError, ValueError) as error:
            raise MprojCacheError("MPROJ_BLOCK_ANCHOR_RECORD: invalid anchor") from error
        if value.as_record() != dict(record):
            raise MprojCacheError("MPROJ_BLOCK_ANCHOR_IDENTITY: anchor record is stale")
        return value


def metadata_event_identity(
    *, metadata_sha256: str, event_record: Mapping[str, Any]
) -> str:
    _sha256("metadata", metadata_sha256)
    return stable_digest(
        {
            "metadata_sha256": metadata_sha256,
            "event": dict(event_record),
        }
    )


def _anchor_body(**values: Any) -> dict[str, Any]:
    return {
        "schema_version": MPROJ_BLOCK_ANCHOR_SCHEMA_VERSION,
        "anchor_version": MPROJ_BLOCK_ANCHOR_VERSION,
        "cache_sha256": values["cache_sha256"],
        "source_sha256": values["source_sha256"],
        "runtime_sha256": values["runtime_sha256"],
        "owner_record_id": values["owner_record_id"],
        "owner_fragment_index": values["owner_fragment_index"],
        "key": values["key"].as_record(),
        "cache_code_offset": values["cache_code_offset"],
        "cache_instruction_sha256": values["cache_instruction_sha256"],
        "metadata_owner_fragment_index": values["metadata_owner_fragment_index"],
        "metadata_sha256": values["metadata_sha256"],
        "metadata_event_id": values["metadata_event_id"],
        "metadata_event_kind": values["metadata_event_kind"],
        "metadata_return_state_hex": values["metadata_return_state"].hex(),
        "entry_binding_profile_hex": values["entry_binding_profile"].hex(),
        "binding_profile_id": values["binding_profile_id"],
        "vector_mapping": _vector_mapping_records(values["metadata_return_state"]),
        "guest_pc_bookkeeping": f"0x{values['guest_pc_bookkeeping']:08x}",
        "live_state": list(values["live_state"]),
        "materialization": dict(values["materialization"]),
    }


def _vector_mapping_records(snapshot: bytes) -> list[dict[str, Any]]:
    return [
        {
            "host_register": f"v{host}",
            "guest_view": view,
            "guest_index": index,
            "guest_byte_offset": offset,
            "byte_size": size,
        }
        for host, view, offset, size, index in _decoded_vector_mapping(snapshot)
    ]


def _decoded_vector_mapping(
    snapshot: bytes,
) -> tuple[tuple[int, str, int, int, int], ...]:
    result: list[tuple[int, str, int, int, int]] = []
    for host, encoded in enumerate(snapshot[:32]):
        if encoded == 0:
            continue
        payload = encoded & 0x7F
        kind = payload & 0x60
        index = payload & 0x1F
        if kind == 0x20:
            view, size, limit = "s", 4, 32
        elif kind == 0x40:
            view, size, limit = "d", 8, 32
        elif kind == 0x60:
            view, size, limit = "q", 16, 16
        else:
            raise MprojCacheError("MPROJ_BLOCK_ANCHOR_VECTOR: invalid vector encoding")
        if index >= limit:
            raise MprojCacheError("MPROJ_BLOCK_ANCHOR_VECTOR: vector index is invalid")
        result.append((host, view, index * size, size, index))
    return tuple(result)


def _validate_vector_snapshot(snapshot: bytes) -> None:
    _decoded_vector_mapping(snapshot)
    if int.from_bytes(snapshot[32:34], "little") not in {1, 2}:
        raise MprojCacheError("MPROJ_BLOCK_ANCHOR_VECTOR: unsupported snapshot format")


def _sha256(name: str, value: str) -> None:
    if len(value) != 64:
        raise MprojCacheError(f"MPROJ_BLOCK_ANCHOR_IDENTITY: invalid {name} digest")
    try:
        int(value, 16)
    except ValueError as error:
        raise MprojCacheError(
            f"MPROJ_BLOCK_ANCHOR_IDENTITY: invalid {name} digest"
        ) from error

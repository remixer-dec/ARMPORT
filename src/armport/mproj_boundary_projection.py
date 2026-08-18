"""Identity-bound architectural projection at an exact Mproj boundary."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Iterable

from .io import stable_digest
from .mproj_bindings import MPROJ_VECTOR_IMAGE_SIZE, MprojDecodedBindingProfile
from .mproj_bridge import MprojCacheError
from .mproj_dispatcher import MprojDispatchKey

MPROJ_BOUNDARY_PROJECTION_SCHEMA_VERSION = 1
MPROJ_BOUNDARY_PROJECTION_VERSION = "executed-boundary-projection-v8-unit-vector-provenance"


@dataclass(frozen=True, slots=True)
class MprojBoundaryProjection:
    """The guest state observable through one validated exit profile.

    Canonical stack writes and dirty resident bindings are the two proved ways
    a translated fragment publishes vector bytes.  Floating comparison flags
    are owned by the last executed FCMP/FCMPE; absent such an instruction the
    incoming FPSCR.NZCV is preserved.  Integer flags remain in PSTATE.
    """

    entry_profile_id: str
    exit_profile_id: str
    next_key: MprojDispatchKey
    integer_nzcv_owner: str
    fpscr_nzcv_owner: str
    live_vector_ranges: tuple[tuple[int, int], ...]
    canonical_spill_ranges: tuple[tuple[int, int], ...]
    dirty_resident_ranges: tuple[tuple[int, int], ...]
    flag_provenance: tuple[dict[str, Any], ...]
    projection_id: str

    def as_record(self) -> dict[str, Any]:
        return {
            **self._identity_body(),
            "projection_id": self.projection_id,
        }

    def _identity_body(self) -> dict[str, Any]:
        return {
            "schema_version": MPROJ_BOUNDARY_PROJECTION_SCHEMA_VERSION,
            "projection_version": MPROJ_BOUNDARY_PROJECTION_VERSION,
            "entry_profile_id": self.entry_profile_id,
            "exit_profile_id": self.exit_profile_id,
            "next_key": self.next_key.as_record(),
            "integer_nzcv_owner": self.integer_nzcv_owner,
            "fpscr_nzcv_owner": self.fpscr_nzcv_owner,
            "live_vector_ranges": _range_records(self.live_vector_ranges),
            "canonical_spill_ranges": _range_records(
                self.canonical_spill_ranges
            ),
            "dirty_resident_ranges": _range_records(
                self.dirty_resident_ranges
            ),
            "flag_provenance": list(self.flag_provenance),
        }

    def project_vector_image(self, *, initial: bytes, executed: bytes) -> bytes:
        if len(initial) != MPROJ_VECTOR_IMAGE_SIZE or len(executed) != len(initial):
            raise MprojCacheError(
                "MPROJ_PROJECTION_VECTOR: canonical vector image has wrong size"
            )
        result = bytearray(initial)
        for start, size in self.live_vector_ranges:
            result[start:start + size] = executed[start:start + size]
        return bytes(result)


def build_mproj_boundary_projection(
    *,
    entry_profile: MprojDecodedBindingProfile,
    exit_profile: MprojDecodedBindingProfile,
    next_key: MprojDispatchKey,
    canonical_spill_ranges: Iterable[tuple[int, int]],
    flag_provenance: Iterable[dict[str, Any]],
    dirty_resident_ranges: Iterable[tuple[int, int]] | None = None,
) -> MprojBoundaryProjection:
    spills = _normalize_ranges(canonical_spill_ranges)
    dirty = _normalize_ranges(
        dirty_resident_ranges
        if dirty_resident_ranges is not None
        else (
            (binding.guest_byte_offset, binding.byte_size)
            for binding in exit_profile.vector_bindings
            if binding.dirty
        )
    )
    live = _normalize_ranges((*spills, *dirty))
    provenance = tuple(dict(item) for item in flag_provenance)
    fpscr_owner = (
        "fp_compare_pstate"
        if any(item.get("kind") == "fp_compare" for item in provenance)
        else "preserved_input"
    )
    integer_owner = (
        "arm32_executable_semantic_repair"
        if any(
            item.get("kind") in {
                "arm32_nzcv_executable_repair",
                "arm32_integer_flag_step_executable_repair",
            }
            for item in provenance
        )
        else "pstate"
    )
    body = {
        "schema_version": MPROJ_BOUNDARY_PROJECTION_SCHEMA_VERSION,
        "projection_version": MPROJ_BOUNDARY_PROJECTION_VERSION,
        "entry_profile_id": entry_profile.profile_id,
        "exit_profile_id": exit_profile.profile_id,
        "next_key": next_key.as_record(),
        "integer_nzcv_owner": integer_owner,
        "fpscr_nzcv_owner": fpscr_owner,
        "live_vector_ranges": _range_records(live),
        "canonical_spill_ranges": _range_records(spills),
        "dirty_resident_ranges": _range_records(dirty),
        "flag_provenance": list(provenance),
    }
    return MprojBoundaryProjection(
        entry_profile_id=entry_profile.profile_id,
        exit_profile_id=exit_profile.profile_id,
        next_key=next_key,
        integer_nzcv_owner=integer_owner,
        fpscr_nzcv_owner=fpscr_owner,
        live_vector_ranges=live,
        canonical_spill_ranges=spills,
        dirty_resident_ranges=dirty,
        flag_provenance=provenance,
        projection_id=stable_digest(body),
    )


def boundary_projection_manifest() -> dict[str, Any]:
    body = {
        "schema_version": MPROJ_BOUNDARY_PROJECTION_SCHEMA_VERSION,
        "projection_version": MPROJ_BOUNDARY_PROJECTION_VERSION,
        "integer_nzcv": "aarch64_pstate_or_hash_bound_arm32_semantic_repair",
        "fpscr_nzcv": "last_executed_fcmp_or_preserved_input_with_guest_pstate_restore",
        "fpcr_fpsr": "architectural_control_and_sticky_status_merge",
        "vector_state": "executed_canonical_spills_plus_dirty_exit_bindings",
        "unknown_binding_words_remain_opaque": True,
        "record_specific_exceptions": False,
    }
    return {**body, "manifest_id": stable_digest(body)}


def _normalize_ranges(values: Iterable[tuple[int, int]]) -> tuple[tuple[int, int], ...]:
    spans = sorted((int(start), int(size)) for start, size in values if int(size) > 0)
    for start, size in spans:
        if start < 0 or start + size > MPROJ_VECTOR_IMAGE_SIZE:
            raise MprojCacheError("MPROJ_PROJECTION_VECTOR: range is outside image")
    merged: list[tuple[int, int]] = []
    for start, size in spans:
        end = start + size
        if merged and start <= merged[-1][0] + merged[-1][1]:
            left, old_size = merged[-1]
            merged[-1] = (left, max(left + old_size, end) - left)
        else:
            merged.append((start, size))
    return tuple(merged)


def _range_records(values: Iterable[tuple[int, int]]) -> list[dict[str, int]]:
    return [{"start": start, "size": size} for start, size in values]

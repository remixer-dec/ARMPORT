"""Immutable records and identities used by Mproj verification construction.

The builder facade keeps orchestration and validation, while these records own
the persisted builder schema/version and their unchanged serialization rules.
"""

from __future__ import annotations

import copy
from collections.abc import Mapping
from dataclasses import dataclass
from typing import Any

from .io import stable_digest
from .mproj_block_anchors import MprojBlockAnchor
from .mproj_bridge import MprojCacheError
from .mproj_dispatcher import MprojDispatchKey
from .mproj_verification_ir import MprojSourceInstruction, MprojVerificationUnit


MPROJ_VERIFICATION_BUILDER_SCHEMA_VERSION = 6
MPROJ_VERIFICATION_BUILDER_VERSION = (
    "paired-cfg-ordered-memory-fault-contracts-v31-conditional-return-tail"
    "-infeasible-path-certificates"
)


@dataclass(frozen=True, slots=True)
class MprojVerificationUnitRejection:
    owner_record_id: str
    owner_fragment_index: int
    decision_id: str
    reason_code: str
    details: dict[str, Any]
    rejection_id: str

    @classmethod
    def create(
        cls,
        *,
        owner_record_id: str,
        owner_fragment_index: int,
        decision_id: str,
        reason_code: str,
        details: Mapping[str, Any] | None = None,
    ) -> "MprojVerificationUnitRejection":
        if not reason_code.startswith("MPROJ_UNIT_BUILD_"):
            raise MprojCacheError("MPROJ_UNIT_BUILD_REJECTION: invalid reason code")
        body = _rejection_body(
            owner_record_id=owner_record_id,
            owner_fragment_index=owner_fragment_index,
            decision_id=decision_id,
            reason_code=reason_code,
            details=copy.deepcopy(dict(details or {})),
        )
        return cls(
            owner_record_id=owner_record_id,
            owner_fragment_index=owner_fragment_index,
            decision_id=decision_id,
            reason_code=reason_code,
            details=body["details"],
            rejection_id=stable_digest(body),
        )

    def as_record(self) -> dict[str, Any]:
        return {
            **_rejection_body(
                owner_record_id=self.owner_record_id,
                owner_fragment_index=self.owner_fragment_index,
                decision_id=self.decision_id,
                reason_code=self.reason_code,
                details=self.details,
            ),
            "rejection_id": self.rejection_id,
        }

    def validate_identity(self) -> None:
        rebuilt = self.create(
            owner_record_id=self.owner_record_id,
            owner_fragment_index=self.owner_fragment_index,
            decision_id=self.decision_id,
            reason_code=self.reason_code,
            details=self.details,
        )
        if rebuilt.rejection_id != self.rejection_id:
            raise MprojCacheError("MPROJ_UNIT_BUILD_REJECTION: identity is stale")

    @classmethod
    def from_record(
        cls, record: Mapping[str, Any]
    ) -> "MprojVerificationUnitRejection":
        try:
            value = cls.create(
                owner_record_id=str(record["owner_record_id"]),
                owner_fragment_index=int(record["owner_fragment_index"]),
                decision_id=str(record["decision_id"]),
                reason_code=str(record["reason_code"]),
                details=record.get("details") or {},
            )
        except (KeyError, TypeError, ValueError) as error:
            raise MprojCacheError(
                "MPROJ_UNIT_BUILD_REJECTION: invalid record"
            ) from error
        if (
            record.get("schema_version") != MPROJ_VERIFICATION_BUILDER_SCHEMA_VERSION
            or record.get("builder_version") != MPROJ_VERIFICATION_BUILDER_VERSION
            or record.get("rejection_id") != value.rejection_id
        ):
            raise MprojCacheError("MPROJ_UNIT_BUILD_REJECTION: identity is stale")
        return value


@dataclass(frozen=True, slots=True)
class _MprojPreHelperSubfragment:
    """Exact fragment or anchored entry region ending at a runtime boundary."""

    required_exits: tuple[dict[str, Any], ...]
    entry_key: MprojDispatchKey
    entry_anchor: MprojBlockAnchor | None
    source_instructions: tuple[MprojSourceInstruction, ...]
    source_effects: tuple[dict[str, Any], ...]
    cache_start: int
    cache_end: int
    cache_code: bytes
    cache_semantics: dict[str, Any]
    attribution_method: str
    cfg_edge_pairs: tuple[tuple[str, str], ...] = ()


@dataclass(frozen=True, slots=True)
class MprojVerificationUnitConstruction:
    units: tuple[MprojVerificationUnit, ...]
    anchors: tuple[MprojBlockAnchor, ...]
    rejections: tuple[MprojVerificationUnitRejection, ...]
    report: dict[str, Any]


def _rejection_body(**values: Any) -> dict[str, Any]:
    return {
        "schema_version": MPROJ_VERIFICATION_BUILDER_SCHEMA_VERSION,
        "builder_version": MPROJ_VERIFICATION_BUILDER_VERSION,
        "owner_record_id": values["owner_record_id"],
        "owner_fragment_index": values["owner_fragment_index"],
        "decision_id": values["decision_id"],
        "reason_code": values["reason_code"],
        "details": copy.deepcopy(values["details"]),
    }

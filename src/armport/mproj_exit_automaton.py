"""Independent two-sided exit tokens for Mproj verification units."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from .io import stable_digest
from .mproj_bridge import MprojCacheError
from .mproj_dispatcher import MprojDispatchKey, MprojIsaState
from .mproj_runtime_state import MprojExitReason
from .mproj_verification_ir import (
    MprojCutpoint,
    MprojCutpointKind,
    MprojCutpointSide,
    MprojPairedExit,
    MprojVerificationUnit,
)


MPROJ_EXIT_AUTOMATON_SCHEMA_VERSION = 1
MPROJ_EXIT_AUTOMATON_VERSION = "independent-edge-aware-paired-exit-v3-endpoint-path"


@dataclass(frozen=True, slots=True)
class MprojExitToken:
    automaton_id: str
    cutpoint_id: str
    side: MprojCutpointSide
    kind: MprojCutpointKind
    key: MprojDispatchKey
    edge_id: str | None
    token_id: str

    def as_record(self) -> dict[str, Any]:
        return {
            **_token_body(
                automaton_id=self.automaton_id,
                cutpoint_id=self.cutpoint_id,
                side=self.side,
                kind=self.kind,
                key=self.key,
                edge_id=self.edge_id,
            ),
            "token_id": self.token_id,
        }


@dataclass(frozen=True, slots=True)
class MprojPairedExitResult:
    automaton_id: str
    cache_token_id: str
    source_token_id: str
    matched_paired_exit_id: str | None
    mismatches: tuple[dict[str, Any], ...]
    result_id: str

    @property
    def matched(self) -> bool:
        return not self.mismatches

    def as_record(self) -> dict[str, Any]:
        return {
            "schema_version": MPROJ_EXIT_AUTOMATON_SCHEMA_VERSION,
            "automaton_version": MPROJ_EXIT_AUTOMATON_VERSION,
            "automaton_id": self.automaton_id,
            "cache_token_id": self.cache_token_id,
            "source_token_id": self.source_token_id,
            "matched_paired_exit_id": self.matched_paired_exit_id,
            "status": "matched" if self.matched else "mismatched",
            "mismatches": list(self.mismatches),
            "result_id": self.result_id,
        }


class MprojPairedExitAutomaton:
    """Capture cache and source boundaries without prescribing either path."""

    def __init__(self, unit: MprojVerificationUnit) -> None:
        unit.validate_identity()
        self.unit = unit
        body = {
            "schema_version": MPROJ_EXIT_AUTOMATON_SCHEMA_VERSION,
            "automaton_version": MPROJ_EXIT_AUTOMATON_VERSION,
            "unit_id": unit.unit_id,
            "cache_sha256": unit.cache_sha256,
            "source_sha256": unit.source_sha256,
            "runtime_sha256": unit.runtime_sha256,
            "paired_exit_ids": [item.paired_exit_id for item in unit.paired_exits],
        }
        self.automaton_id = stable_digest(body)
        self._paired_by_cache: dict[str, MprojPairedExit] = {}
        self._paired_by_source: dict[str, tuple[MprojPairedExit, ...]] = {}
        self._tokens: dict[str, MprojExitToken] = {}
        source_pairs: dict[str, list[MprojPairedExit]] = {}
        for paired in unit.paired_exits:
            cache_token = self._make_token(paired.cache_cutpoint)
            if cache_token.token_id in self._paired_by_cache:
                raise MprojCacheError("MPROJ_EXIT_AUTOMATON: duplicate cache token")
            self._paired_by_cache[cache_token.token_id] = paired
            for cutpoint in paired.source_cutpoints:
                source_token = self._make_token(cutpoint)
                source_pairs.setdefault(source_token.token_id, []).append(paired)
        self._paired_by_source = {
            key: tuple(values) for key, values in source_pairs.items()
        }

    @property
    def source_stop_guest_pcs(self) -> frozenset[int]:
        return frozenset(
            token.key.guest_pc
            for token in self._tokens.values()
            if token.side is MprojCutpointSide.SOURCE
            and token.kind is not MprojCutpointKind.FAULT_RESTART
        )

    @property
    def cache_stop_code_offsets(self) -> frozenset[int]:
        return frozenset(
            paired.cache_cutpoint.cache_code_offset
            for paired in self.unit.paired_exits
            if paired.cache_cutpoint.cache_code_offset is not None
            and paired.exit_kind is not MprojCutpointKind.FAULT_RESTART
        )

    def cache_token_at_code_offset(
        self,
        code_offset: int,
        *,
        observed_edge_id: str | None = None,
        observed_edge_is_local_trace: bool = False,
    ) -> MprojExitToken:
        candidates = [
            self._token_for_cutpoint(paired.cache_cutpoint)
            for paired in self.unit.paired_exits
            if paired.cache_cutpoint.cache_code_offset == code_offset
            and paired.exit_kind is not MprojCutpointKind.FAULT_RESTART
        ]
        edge_candidates = [
            item for item in candidates if item.edge_id == observed_edge_id
        ]
        if edge_candidates:
            candidates = edge_candidates
        elif observed_edge_id in self.unit.required_path_outcome_ids or (
            observed_edge_id is not None and observed_edge_is_local_trace
        ):
            endpoint_candidates = [
                item
                for item in candidates
                if item.edge_id not in self.unit.required_path_outcome_ids
            ]
            if len({item.token_id for item in endpoint_candidates}) == 1:
                candidates = endpoint_candidates
        unique = {item.token_id: item for item in candidates}
        if len(unique) != 1:
            raise MprojCacheError(
                "MPROJ_EXIT_AUTOMATON: cache boundary is undeclared or ambiguous"
            )
        return next(iter(unique.values()))

    def source_token_at(
        self,
        *,
        guest_pc: int,
        isa_state: MprojIsaState,
        observed_edge_id: str | None = None,
        observed_edge_is_local_trace: bool = False,
    ) -> MprojExitToken:
        candidates = [
            token
            for token in self._tokens.values()
            if token.side is MprojCutpointSide.SOURCE
            and token.kind is not MprojCutpointKind.FAULT_RESTART
            and token.key.guest_pc == guest_pc
            and token.key.isa_state is isa_state
        ]
        edge_candidates = [
            item for item in candidates if item.edge_id == observed_edge_id
        ]
        if edge_candidates:
            candidates = edge_candidates
        elif observed_edge_id in self.unit.required_path_outcome_ids or (
            observed_edge_id is not None and observed_edge_is_local_trace
        ):
            endpoint_candidates = [
                item
                for item in candidates
                if item.edge_id not in self.unit.required_path_outcome_ids
            ]
            if len({item.token_id for item in endpoint_candidates}) == 1:
                candidates = endpoint_candidates
        unique = {item.token_id: item for item in candidates}
        if len(unique) != 1:
            raise MprojCacheError(
                "MPROJ_EXIT_AUTOMATON: source boundary is undeclared or ambiguous"
            )
        return next(iter(unique.values()))

    def capture_cache(
        self,
        *,
        next_key: MprojDispatchKey,
        exit_reason: MprojExitReason,
        typed_exit: dict[str, Any],
    ) -> MprojExitToken:
        return self._capture(
            side=MprojCutpointSide.CACHE,
            next_key=next_key,
            exit_reason=exit_reason,
            typed_exit=typed_exit,
        )

    def capture_source(
        self,
        *,
        next_key: MprojDispatchKey,
        exit_reason: MprojExitReason,
        typed_exit: dict[str, Any],
    ) -> MprojExitToken:
        return self._capture(
            side=MprojCutpointSide.SOURCE,
            next_key=next_key,
            exit_reason=exit_reason,
            typed_exit=typed_exit,
        )

    def compare(
        self, *, cache_token: MprojExitToken, source_token: MprojExitToken
    ) -> MprojPairedExitResult:
        self._validate_token(cache_token, MprojCutpointSide.CACHE)
        self._validate_token(source_token, MprojCutpointSide.SOURCE)
        paired = self._paired_by_cache.get(cache_token.token_id)
        if paired is None:
            raise MprojCacheError("MPROJ_EXIT_AUTOMATON: cache token is undeclared")
        source_ids = {
            self._token_for_cutpoint(item).token_id for item in paired.source_cutpoints
        }
        mismatches: list[dict[str, Any]] = []
        if source_token.token_id not in source_ids:
            mismatches.extend(
                (
                    {
                        "code": "MPROJ_DIFF_EXIT",
                        "path": "exit.token",
                        "source_value": source_token.as_record(),
                        "cache_value": cache_token.as_record(),
                    },
                    {
                        "code": "MPROJ_DIFF_NEXT_KEY",
                        "path": "exit.next_key",
                        "source_value": source_token.key.as_record(),
                        "cache_value": cache_token.key.as_record(),
                    },
                )
            )
        body = {
            "schema_version": MPROJ_EXIT_AUTOMATON_SCHEMA_VERSION,
            "automaton_version": MPROJ_EXIT_AUTOMATON_VERSION,
            "automaton_id": self.automaton_id,
            "cache_token_id": cache_token.token_id,
            "source_token_id": source_token.token_id,
            "matched_paired_exit_id": paired.paired_exit_id if not mismatches else None,
            "mismatches": mismatches,
        }
        return MprojPairedExitResult(
            automaton_id=self.automaton_id,
            cache_token_id=cache_token.token_id,
            source_token_id=source_token.token_id,
            matched_paired_exit_id=paired.paired_exit_id if not mismatches else None,
            mismatches=tuple(mismatches),
            result_id=stable_digest(body),
        )

    def token_from_id(self, token_id: str) -> MprojExitToken:
        token = self._tokens.get(token_id)
        if token is None:
            raise MprojCacheError("MPROJ_EXIT_AUTOMATON: unknown token identity")
        return token

    def as_record(self) -> dict[str, Any]:
        body = {
            "schema_version": MPROJ_EXIT_AUTOMATON_SCHEMA_VERSION,
            "automaton_version": MPROJ_EXIT_AUTOMATON_VERSION,
            "unit_id": self.unit.unit_id,
            "cache_sha256": self.unit.cache_sha256,
            "source_sha256": self.unit.source_sha256,
            "runtime_sha256": self.unit.runtime_sha256,
            "paired_exit_ids": [item.paired_exit_id for item in self.unit.paired_exits],
        }
        return {**body, "automaton_id": self.automaton_id}

    def _capture(
        self,
        *,
        side: MprojCutpointSide,
        next_key: MprojDispatchKey,
        exit_reason: MprojExitReason,
        typed_exit: dict[str, Any],
    ) -> MprojExitToken:
        edge_id = typed_exit.get("edge_id")
        kind = _kind_for_exit(exit_reason=exit_reason, typed_exit=typed_exit)
        candidates = [
            item
            for item in self._tokens.values()
            if item.side is side
            and item.key == next_key
            and item.kind is kind
            and (edge_id is None or item.edge_id == edge_id)
        ]
        if len(candidates) != 1:
            key_candidates = [
                item
                for item in self._tokens.values()
                if item.side is side and item.key == next_key
            ]
            kind_candidates = [
                item for item in key_candidates if item.kind is kind
            ]
            raise MprojCacheError(
                "MPROJ_EXIT_AUTOMATON: observed boundary is undeclared or ambiguous "
                f"side={side.value} exit={exit_reason.value} kind={kind.value} "
                f"key_candidates={len(key_candidates)} "
                f"kind_candidates={len(kind_candidates)} "
                f"edge_candidates={len(candidates)}"
            )
        return candidates[0]

    def _make_token(self, cutpoint: MprojCutpoint) -> MprojExitToken:
        token_id = stable_digest(
            _token_body(
                automaton_id=self.automaton_id,
                cutpoint_id=cutpoint.cutpoint_id,
                side=cutpoint.side,
                kind=cutpoint.kind,
                key=cutpoint.key,
                edge_id=cutpoint.edge_id,
            )
        )
        token = MprojExitToken(
            automaton_id=self.automaton_id,
            cutpoint_id=cutpoint.cutpoint_id,
            side=cutpoint.side,
            kind=cutpoint.kind,
            key=cutpoint.key,
            edge_id=cutpoint.edge_id,
            token_id=token_id,
        )
        old = self._tokens.setdefault(token_id, token)
        if old != token:
            raise MprojCacheError("MPROJ_EXIT_AUTOMATON: token collision")
        return old

    def _token_for_cutpoint(self, cutpoint: MprojCutpoint) -> MprojExitToken:
        expected = stable_digest(
            _token_body(
                automaton_id=self.automaton_id,
                cutpoint_id=cutpoint.cutpoint_id,
                side=cutpoint.side,
                kind=cutpoint.kind,
                key=cutpoint.key,
                edge_id=cutpoint.edge_id,
            )
        )
        return self.token_from_id(expected)

    def _validate_token(
        self, token: MprojExitToken, side: MprojCutpointSide
    ) -> None:
        if (
            token.automaton_id != self.automaton_id
            or token.side is not side
            or self._tokens.get(token.token_id) != token
            or stable_digest(
                _token_body(
                    automaton_id=token.automaton_id,
                    cutpoint_id=token.cutpoint_id,
                    side=token.side,
                    kind=token.kind,
                    key=token.key,
                    edge_id=token.edge_id,
                )
            )
            != token.token_id
        ):
            raise MprojCacheError("MPROJ_EXIT_AUTOMATON: token identity is stale")


def _token_body(**values: Any) -> dict[str, Any]:
    return {
        "schema_version": MPROJ_EXIT_AUTOMATON_SCHEMA_VERSION,
        "automaton_version": MPROJ_EXIT_AUTOMATON_VERSION,
        "automaton_id": values["automaton_id"],
        "cutpoint_id": values["cutpoint_id"],
        "side": values["side"].value,
        "kind": values["kind"].value,
        "key": values["key"].as_record(),
        "edge_id": values["edge_id"],
    }


def _kind_for_exit(
    *, exit_reason: MprojExitReason, typed_exit: dict[str, Any]
) -> MprojCutpointKind:
    value = str(typed_exit.get("exit_kind") or typed_exit.get("kind") or "")
    if value == "declared_cache_runtime_helper":
        return MprojCutpointKind.PRE_HELPER
    if value == "validated_future_entry" or exit_reason is MprojExitReason.FUTURE:
        return MprojCutpointKind.FUTURE_ENTRY
    if value == "validated_runtime_prefix_boundary":
        return MprojCutpointKind.RUNTIME_PREFIX
    if value == "declared_indirect_resolver":
        return MprojCutpointKind.INDIRECT_RESOLVER
    if value in {"decoded_guest_fault_boundary", "decoded_cache_fault_boundary"}:
        return MprojCutpointKind.FAULT_RESTART
    if exit_reason is MprojExitReason.SYSCALL:
        return MprojCutpointKind.SYSCALL
    if exit_reason is MprojExitReason.RETURN:
        return MprojCutpointKind.NATIVE_RETURN
    if value in {"matched_guest_boundary", "unit_successor"}:
        return (
            MprojCutpointKind.UNIT_SUCCESSOR
            if value == "unit_successor"
            else MprojCutpointKind.FRAGMENT_EXIT
        )
    if exit_reason is MprojExitReason.FRAGMENT_EXIT:
        return MprojCutpointKind.FRAGMENT_EXIT
    raise MprojCacheError("MPROJ_EXIT_AUTOMATON: unsupported exit kind")

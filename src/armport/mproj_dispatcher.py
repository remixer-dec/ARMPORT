"""Fail-closed dispatch over validated Mproj fragment and Future records."""

from __future__ import annotations

import hashlib
import threading
from dataclasses import dataclass
from enum import Enum
from pathlib import Path
from typing import Any, Callable

from .io import sha256_file, stable_digest
from .mproj_bridge import (
    MprojCache,
    MprojCacheError,
    _validate_cache_source_identity,
    _validate_native_binary,
)

MPROJ_DISPATCHER_SCHEMA_VERSION = 1
MPROJ_DISPATCHER_CONTRACT_VERSION = "guest-pc-state-binding-v1"
_EMPTY_SLOT = 0xFFFF_FFFF


class MprojDispatchError(MprojCacheError):
    """A dispatch key or resolution result violated the runtime contract."""


class MprojIsaState(str, Enum):
    ARM = "arm"
    THUMB = "thumb"


class MprojExecutionKind(str, Enum):
    CACHED_FRAGMENT = "cached_fragment"
    TRANSLATOR = "translator"
    EMULATOR = "emulator"


@dataclass(frozen=True, slots=True, order=True)
class MprojDispatchKey:
    guest_pc: int
    isa_state: MprojIsaState
    bindings_index: int

    def __post_init__(self) -> None:
        if not 0 <= self.guest_pc <= 0xFFFF_FFFE:
            raise MprojDispatchError("MPROJ_DISPATCH_PC: guest PC is outside ARM32")
        if self.guest_pc & 1:
            raise MprojDispatchError(
                "MPROJ_DISPATCH_PC: guest PC must be canonical without a state bit"
            )
        alignment = 4 if self.isa_state is MprojIsaState.ARM else 2
        if self.guest_pc % alignment:
            raise MprojDispatchError(
                "MPROJ_DISPATCH_PC: guest PC is misaligned for its ISA state"
            )
        if not 0 <= self.bindings_index <= 0xFFFF_FFFF:
            raise MprojDispatchError(
                "MPROJ_DISPATCH_BINDING: binding index is outside uint32"
            )

    @classmethod
    def from_guest_id(cls, guest_id: int, bindings_index: int) -> "MprojDispatchKey":
        return cls(
            guest_pc=guest_id & ~1,
            isa_state=(
                MprojIsaState.THUMB if guest_id & 1 else MprojIsaState.ARM
            ),
            bindings_index=bindings_index,
        )

    @classmethod
    def create(
        cls, *, guest_pc: int, isa_state: str, bindings_index: int
    ) -> "MprojDispatchKey":
        try:
            state = MprojIsaState(isa_state)
        except ValueError as error:
            raise MprojDispatchError(
                "MPROJ_DISPATCH_STATE: ISA state must be arm or thumb"
            ) from error
        return cls(guest_pc, state, bindings_index)

    @property
    def guest_id(self) -> int:
        return self.guest_pc | int(self.isa_state is MprojIsaState.THUMB)

    def as_record(self) -> dict[str, Any]:
        return {
            "guest_pc": f"0x{self.guest_pc:x}",
            "guest_id": f"0x{self.guest_id:x}",
            "isa_state": self.isa_state.value,
            "bindings_index": self.bindings_index,
        }


@dataclass(frozen=True, slots=True)
class MprojDispatchTarget:
    key: MprojDispatchKey
    execution_kind: MprojExecutionKind
    artifact_sha256: str
    code_offset: int
    code_size: int
    code_sha256: str
    binding_profile_sha256: str
    evidence_tier: str
    validation_id: str
    fragment_index: int | None = None
    fallback_request_id: str | None = None

    def as_record(self) -> dict[str, Any]:
        return {
            "key": self.key.as_record(),
            "execution_kind": self.execution_kind.value,
            "code_locator": {
                "artifact_sha256": self.artifact_sha256,
                "offset": self.code_offset,
                "size": self.code_size,
                "code_sha256": self.code_sha256,
            },
            "binding_profile_sha256": self.binding_profile_sha256,
            "evidence_tier": self.evidence_tier,
            "validation_id": self.validation_id,
            "fragment_index": self.fragment_index,
            "fallback_request_id": self.fallback_request_id,
            "contains_native_address": False,
        }


@dataclass(frozen=True, slots=True)
class MprojFallbackRequest:
    request_id: str
    dispatcher_contract_id: str
    future_key: MprojDispatchKey
    target_key: MprojDispatchKey
    cache_sha256: str
    source_sha256: str
    runtime_sha256: str
    binding_profile_sha256: str

    def as_record(self) -> dict[str, Any]:
        return {
            "request_id": self.request_id,
            "dispatcher_contract_id": self.dispatcher_contract_id,
            "future_key": self.future_key.as_record(),
            "target_key": self.target_key.as_record(),
            "cache_sha256": self.cache_sha256,
            "source_sha256": self.source_sha256,
            "runtime_sha256": self.runtime_sha256,
            "binding_profile_sha256": self.binding_profile_sha256,
        }


@dataclass(frozen=True, slots=True)
class MprojFallbackTarget:
    request_id: str
    key: MprojDispatchKey
    execution_kind: MprojExecutionKind
    artifact_sha256: str
    code_offset: int
    code_size: int
    code_sha256: str
    evidence_tier: str
    validation_id: str
    cacheable: bool = True


@dataclass(frozen=True, slots=True)
class MprojFutureResolution:
    future_key: MprojDispatchKey
    target: MprojDispatchTarget
    resolution_path: str
    dynamic_cache_hit: bool
    event_id: str

    def as_record(self) -> dict[str, Any]:
        return {
            "future_key": self.future_key.as_record(),
            "target": self.target.as_record(),
            "resolution_path": self.resolution_path,
            "dynamic_cache_hit": self.dynamic_cache_hit,
            "event_id": self.event_id,
        }


FallbackResolver = Callable[[MprojFallbackRequest], MprojFallbackTarget]


def build_mproj_dispatcher(
    *, cache: MprojCache, source_path: Path, runtime_binary: Path
) -> "MprojDispatcher":
    """Build a dispatcher only after source/cache/runtime identity validation."""

    source = source_path.resolve()
    runtime = runtime_binary.resolve()
    _validate_cache_source_identity(cache, source)
    _validate_native_binary(runtime)
    return MprojDispatcher(
        cache=cache,
        source_sha256=sha256_file(source),
        runtime_sha256=sha256_file(runtime),
    )


class MprojDispatcher:
    """Exact cache dispatcher that never exposes an unchecked native address."""

    def __init__(
        self,
        *,
        cache: MprojCache,
        source_sha256: str,
        runtime_sha256: str,
    ) -> None:
        _require_sha256("source", source_sha256)
        _require_sha256("runtime", runtime_sha256)
        _require_sha256("cache", cache.sha256)
        self.cache = cache
        self.source_sha256 = source_sha256
        self.runtime_sha256 = runtime_sha256
        self._fragments: dict[MprojDispatchKey, MprojDispatchTarget] = {}
        self._futures: dict[MprojDispatchKey, tuple[int, ...]] = {}
        self._dynamic: dict[MprojDispatchKey, MprojDispatchTarget] = {}
        self._events: list[dict[str, Any]] = []
        self._lock = threading.RLock()

        active = sorted(
            value for value in set(cache.fragment_hash_slots) if value != _EMPTY_SLOT
        )
        for fragment_index in active:
            fragment = cache.fragments[fragment_index]
            key = MprojDispatchKey.from_guest_id(
                fragment.guest_id, fragment.bindings_index
            )
            self._validate_binding(key)
            if key in self._fragments:
                raise MprojDispatchError(
                    "MPROJ_DISPATCH_AMBIGUOUS: active fragments share one exact key"
                )
            code_offset = fragment.code_offset_instructions * 4
            code_sha256 = hashlib.sha256(fragment.code).hexdigest()
            binding_sha256 = self._binding_sha256(key.bindings_index)
            target_body = {
                "schema_version": MPROJ_DISPATCHER_SCHEMA_VERSION,
                "key": key.as_record(),
                "cache_sha256": cache.sha256,
                "source_sha256": source_sha256,
                "runtime_sha256": runtime_sha256,
                "fragment_index": fragment_index,
                "code_offset": code_offset,
                "code_size": len(fragment.code),
                "code_sha256": code_sha256,
                "binding_profile_sha256": binding_sha256,
            }
            self._fragments[key] = MprojDispatchTarget(
                key=key,
                execution_kind=MprojExecutionKind.CACHED_FRAGMENT,
                artifact_sha256=cache.sha256,
                code_offset=code_offset,
                code_size=len(fragment.code),
                code_sha256=code_sha256,
                binding_profile_sha256=binding_sha256,
                evidence_tier="E1",
                validation_id=stable_digest(target_body),
                fragment_index=fragment_index,
            )

        future_lists: dict[MprojDispatchKey, list[int]] = {}
        for future_index, future in enumerate(cache.futures):
            key = MprojDispatchKey.from_guest_id(future.guest_id, future.bindings_index)
            self._validate_binding(key)
            future_lists.setdefault(key, []).append(future_index)
        self._futures = {
            key: tuple(indices) for key, indices in sorted(future_lists.items())
        }
        contract_body = {
            "schema_version": MPROJ_DISPATCHER_SCHEMA_VERSION,
            "contract_version": MPROJ_DISPATCHER_CONTRACT_VERSION,
            "cache_sha256": cache.sha256,
            "source_sha256": source_sha256,
            "runtime_sha256": runtime_sha256,
            "fragment_keys_digest": stable_digest(
                [key.as_record() for key in sorted(self._fragments)]
            ),
            "future_keys_digest": stable_digest(
                [key.as_record() for key in sorted(self._futures)]
            ),
            "binding_profiles_digest": stable_digest(
                [self._binding_sha256(index) for index in range(len(cache.binding_profiles))]
            ),
        }
        self.contract_id = stable_digest(contract_body)

    def lookup(self, key: MprojDispatchKey) -> MprojDispatchTarget | None:
        self._validate_binding(key)
        with self._lock:
            return self._fragments.get(key) or self._dynamic.get(key)

    @property
    def fragment_keys(self) -> tuple[MprojDispatchKey, ...]:
        """Publish exact active keys without exposing cache-native addresses."""

        return tuple(sorted(self._fragments))

    @property
    def future_keys(self) -> tuple[MprojDispatchKey, ...]:
        return tuple(sorted(self._futures))

    def require(self, key: MprojDispatchKey) -> MprojDispatchTarget:
        target = self.lookup(key)
        if target is None:
            raise MprojDispatchError("MPROJ_DISPATCH_MISS: no validated exact target")
        return target

    def is_future(self, key: MprojDispatchKey) -> bool:
        self._validate_binding(key)
        return key in self._futures

    def resolve_future(
        self,
        *,
        future_key: MprojDispatchKey,
        target_key: MprojDispatchKey,
        fallback: FallbackResolver | None = None,
    ) -> MprojFutureResolution:
        self._validate_binding(future_key)
        self._validate_binding(target_key)
        if future_key not in self._futures:
            raise MprojDispatchError(
                "MPROJ_FUTURE_KEY: resolver source is not a validated Future"
            )
        with self._lock:
            static_target = self._fragments.get(target_key)
            if static_target is not None:
                return self._record_resolution(
                    future_key=future_key,
                    target=static_target,
                    resolution_path="existing_cached_fragment",
                    dynamic_cache_hit=False,
                )
            dynamic_target = self._dynamic.get(target_key)
            if dynamic_target is not None:
                return self._record_resolution(
                    future_key=future_key,
                    target=dynamic_target,
                    resolution_path="dynamic_identity_cache",
                    dynamic_cache_hit=True,
                )
            if fallback is None:
                raise MprojDispatchError(
                    "MPROJ_FUTURE_FALLBACK_REQUIRED: target is not cached"
                )
            request = self._fallback_request(future_key, target_key)
            candidate = fallback(request)
            target = self._validate_fallback(request, candidate)
            if candidate.cacheable:
                self._dynamic[target_key] = target
            return self._record_resolution(
                future_key=future_key,
                target=target,
                resolution_path=f"{target.execution_kind.value}_fallback",
                dynamic_cache_hit=False,
            )

    def manifest(self, *, include_dynamic_entries: bool = True) -> dict[str, Any]:
        with self._lock:
            body: dict[str, Any] = {
                "schema_version": MPROJ_DISPATCHER_SCHEMA_VERSION,
                "contract_version": MPROJ_DISPATCHER_CONTRACT_VERSION,
                "contract_id": self.contract_id,
                "cache_sha256": self.cache.sha256,
                "source_sha256": self.source_sha256,
                "runtime_sha256": self.runtime_sha256,
                "static_fragment_targets": len(self._fragments),
                "future_keys": len(self._futures),
                "future_records": sum(len(value) for value in self._futures.values()),
                "dynamic_targets": len(self._dynamic),
                "fragment_keys_digest": stable_digest(
                    [key.as_record() for key in sorted(self._fragments)]
                ),
                "future_keys_digest": stable_digest(
                    [key.as_record() for key in sorted(self._futures)]
                ),
                "events": list(self._events),
                "policy": {
                    "exact_guest_pc_required": True,
                    "exact_isa_state_required": True,
                    "exact_binding_profile_required": True,
                    "raw_native_addresses_returned": False,
                    "fallback_results_are_identity_bound": True,
                },
            }
            if include_dynamic_entries:
                body["dynamic_entries"] = [
                    self._dynamic[key].as_record() for key in sorted(self._dynamic)
                ]
            return {**body, "manifest_id": stable_digest(body)}

    def _fallback_request(
        self, future_key: MprojDispatchKey, target_key: MprojDispatchKey
    ) -> MprojFallbackRequest:
        body = {
            "schema_version": MPROJ_DISPATCHER_SCHEMA_VERSION,
            "dispatcher_contract_id": self.contract_id,
            "future_key": future_key.as_record(),
            "target_key": target_key.as_record(),
            "cache_sha256": self.cache.sha256,
            "source_sha256": self.source_sha256,
            "runtime_sha256": self.runtime_sha256,
            "binding_profile_sha256": self._binding_sha256(
                target_key.bindings_index
            ),
        }
        return MprojFallbackRequest(
            request_id=stable_digest(body),
            dispatcher_contract_id=self.contract_id,
            future_key=future_key,
            target_key=target_key,
            cache_sha256=self.cache.sha256,
            source_sha256=self.source_sha256,
            runtime_sha256=self.runtime_sha256,
            binding_profile_sha256=self._binding_sha256(
                target_key.bindings_index
            ),
        )

    def _validate_fallback(
        self,
        request: MprojFallbackRequest,
        candidate: MprojFallbackTarget,
    ) -> MprojDispatchTarget:
        if not isinstance(candidate, MprojFallbackTarget):
            raise MprojDispatchError(
                "MPROJ_FUTURE_FALLBACK_RESULT: resolver returned the wrong type"
            )
        if candidate.request_id != request.request_id or candidate.key != request.target_key:
            raise MprojDispatchError(
                "MPROJ_FUTURE_FALLBACK_IDENTITY: result is not bound to the request"
            )
        if candidate.execution_kind not in {
            MprojExecutionKind.TRANSLATOR,
            MprojExecutionKind.EMULATOR,
        }:
            raise MprojDispatchError(
                "MPROJ_FUTURE_FALLBACK_KIND: fallback must be translator or emulator"
            )
        for name, value in (
            ("artifact", candidate.artifact_sha256),
            ("code", candidate.code_sha256),
            ("validation", candidate.validation_id),
        ):
            _require_sha256(name, value)
        if candidate.code_offset < 0 or candidate.code_offset % 4:
            raise MprojDispatchError(
                "MPROJ_FUTURE_FALLBACK_CODE: entry offset is not AArch64-aligned"
            )
        if candidate.code_size <= 0 or candidate.code_size % 4:
            raise MprojDispatchError(
                "MPROJ_FUTURE_FALLBACK_CODE: code size is not AArch64-aligned"
            )
        if candidate.evidence_tier not in {"E1", "E2", "E3", "E4"}:
            raise MprojDispatchError(
                "MPROJ_FUTURE_FALLBACK_TIER: executable fallback has no valid tier"
            )
        return MprojDispatchTarget(
            key=candidate.key,
            execution_kind=candidate.execution_kind,
            artifact_sha256=candidate.artifact_sha256,
            code_offset=candidate.code_offset,
            code_size=candidate.code_size,
            code_sha256=candidate.code_sha256,
            binding_profile_sha256=request.binding_profile_sha256,
            evidence_tier=candidate.evidence_tier,
            validation_id=candidate.validation_id,
            fallback_request_id=request.request_id,
        )

    def _record_resolution(
        self,
        *,
        future_key: MprojDispatchKey,
        target: MprojDispatchTarget,
        resolution_path: str,
        dynamic_cache_hit: bool,
    ) -> MprojFutureResolution:
        body = {
            "sequence": len(self._events),
            "future_key": future_key.as_record(),
            "target_validation_id": target.validation_id,
            "resolution_path": resolution_path,
            "dynamic_cache_hit": dynamic_cache_hit,
        }
        event_id = stable_digest(body)
        self._events.append({**body, "event_id": event_id})
        return MprojFutureResolution(
            future_key=future_key,
            target=target,
            resolution_path=resolution_path,
            dynamic_cache_hit=dynamic_cache_hit,
            event_id=event_id,
        )

    def _validate_binding(self, key: MprojDispatchKey) -> None:
        if key.bindings_index >= len(self.cache.binding_profiles):
            raise MprojDispatchError(
                "MPROJ_DISPATCH_BINDING: key does not name a cache binding profile"
            )

    def _binding_sha256(self, bindings_index: int) -> str:
        return hashlib.sha256(
            self.cache.binding_profiles[bindings_index].raw
        ).hexdigest()


def _require_sha256(name: str, value: str) -> None:
    if len(value) != 64:
        raise MprojDispatchError(f"MPROJ_DISPATCH_IDENTITY: {name} SHA-256 is invalid")
    try:
        int(value, 16)
    except ValueError as error:
        raise MprojDispatchError(
            f"MPROJ_DISPATCH_IDENTITY: {name} SHA-256 is invalid"
        ) from error

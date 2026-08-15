"""Identity-bound targeted fault scenarios for decoded Mproj fault sites."""

from __future__ import annotations

import hashlib
from dataclasses import dataclass, replace
from typing import Any, Iterable

from .io import stable_digest
from .mproj_bridge import MprojCacheError
from .mproj_dispatcher import MprojDispatchKey
from .mproj_fault_metadata import MprojDecodedMetadataEvent

MPROJ_FAULT_SCENARIO_SCHEMA_VERSION = 1
MPROJ_FAULT_SCENARIO_SUITE_VERSION = (
    "decoded-site-protection-transition-v8-ordered-event"
)


@dataclass(frozen=True, slots=True)
class MprojFaultScenario:
    fragment_index: int
    decision_id: str
    key: MprojDispatchKey
    fault_id: str
    guest_pc: int
    cache_instruction_offset: int
    access_class: str
    denial_mode: str
    adjust_register: int | None
    adjust_offset: int
    restart_sequence_length: int
    metadata_sha256: str
    deterministic_seed: int
    materialization_recipe_id: str
    materialization_mode: str
    materialization_pointer_register: int | None
    materialization_register_value: int
    materialization_memory_word: int
    scenario_id: str

    def as_record(self) -> dict[str, Any]:
        return {**self._identity_body(), "scenario_id": self.scenario_id}

    def validate_identity(self) -> None:
        if self.scenario_id != stable_digest(self._identity_body()):
            raise MprojCacheError(
                "MPROJ_FAULT_SCENARIO_IDENTITY: scenario identity is stale"
            )
        expected_denial = {
            "read": "deny_read_at_target_page",
            "write": "deny_write_at_target_page",
            "read_write": "deny_read_write_at_target_page",
        }.get(self.access_class)
        if expected_denial != self.denial_mode:
            raise MprojCacheError(
                "MPROJ_FAULT_SCENARIO_ACCESS: denial mode is inconsistent"
            )

    def _identity_body(self) -> dict[str, Any]:
        return {
            "schema_version": MPROJ_FAULT_SCENARIO_SCHEMA_VERSION,
            "scenario_suite_version": MPROJ_FAULT_SCENARIO_SUITE_VERSION,
            "fragment_index": self.fragment_index,
            "decision_id": self.decision_id,
            "key": self.key.as_record(),
            "fault_id": self.fault_id,
            "guest_pc": f"0x{self.guest_pc:x}",
            "cache_instruction_offset": self.cache_instruction_offset,
            "access_class": self.access_class,
            "denial_mode": self.denial_mode,
            "protection_transition": "immediately_before_exact_decoded_instruction",
            "adjust_register": self.adjust_register,
            "adjust_offset": self.adjust_offset,
            "restart_sequence_length": self.restart_sequence_length,
            "metadata_sha256": self.metadata_sha256,
            "deterministic_seed": self.deterministic_seed,
            "materialization_recipe_id": self.materialization_recipe_id,
            "materialization_mode": self.materialization_mode,
            "materialization_pointer_register": (
                self.materialization_pointer_register
            ),
            "materialization_register_value": (
                f"0x{self.materialization_register_value:08x}"
            ),
            "materialization_memory_word": (
                f"0x{self.materialization_memory_word:08x}"
            ),
        }

    def with_materialization(
        self,
        *,
        mode: str,
        pointer_register: int | None,
        register_value: int,
        memory_word: int,
        recipe_id: str,
    ) -> "MprojFaultScenario":
        if mode not in {
            "generated",
            "uniform_bounded",
            "single_bounded_pointer",
            "single_scalar",
        }:
            raise MprojCacheError(
                "MPROJ_FAULT_SCENARIO_MATERIALIZATION: unknown mode"
            )
        if mode in {"single_bounded_pointer", "single_scalar"}:
            if pointer_register is None or not 0 <= pointer_register <= 12:
                raise MprojCacheError(
                    "MPROJ_FAULT_SCENARIO_MATERIALIZATION: invalid pointer register"
                )
        elif pointer_register is not None:
            raise MprojCacheError(
                "MPROJ_FAULT_SCENARIO_MATERIALIZATION: unexpected pointer register"
            )
        if not 0 <= register_value <= 0xFFFF_FFFF:
            raise MprojCacheError(
                "MPROJ_FAULT_SCENARIO_MATERIALIZATION: invalid register value"
            )
        if mode == "single_bounded_pointer" and register_value != 0x3000_0100:
            raise MprojCacheError(
                "MPROJ_FAULT_SCENARIO_MATERIALIZATION: bounded pointer is stale"
            )
        if mode not in {"single_bounded_pointer", "single_scalar"} and register_value:
            raise MprojCacheError(
                "MPROJ_FAULT_SCENARIO_MATERIALIZATION: unexpected register value"
            )
        if not 0 <= memory_word <= 0xFFFF_FFFF:
            raise MprojCacheError(
                "MPROJ_FAULT_SCENARIO_MATERIALIZATION: invalid memory word"
            )
        if len(recipe_id) != 64:
            raise MprojCacheError(
                "MPROJ_FAULT_SCENARIO_MATERIALIZATION: invalid recipe identity"
            )
        candidate = MprojFaultScenario(
            fragment_index=self.fragment_index,
            decision_id=self.decision_id,
            key=self.key,
            fault_id=self.fault_id,
            guest_pc=self.guest_pc,
            cache_instruction_offset=self.cache_instruction_offset,
            access_class=self.access_class,
            denial_mode=self.denial_mode,
            adjust_register=self.adjust_register,
            adjust_offset=self.adjust_offset,
            restart_sequence_length=self.restart_sequence_length,
            metadata_sha256=self.metadata_sha256,
            deterministic_seed=self.deterministic_seed,
            materialization_recipe_id=recipe_id,
            materialization_mode=mode,
            materialization_pointer_register=pointer_register,
            materialization_register_value=register_value,
            materialization_memory_word=memory_word,
            scenario_id="0" * 64,
        )
        return replace(
            candidate,
            scenario_id=stable_digest(candidate._identity_body()),
        )


def build_mproj_fault_scenarios(
    *,
    fragment_index: int,
    decision_id: str,
    key: MprojDispatchKey,
    metadata: bytes,
    events: Iterable[MprojDecodedMetadataEvent],
    required_faults: Iterable[dict[str, Any]],
    access_classes: dict[int, str],
    master_seed: int,
) -> tuple[MprojFaultScenario, ...]:
    required_values = (
        required_faults.values()
        if isinstance(required_faults, dict)
        else required_faults
    )
    required_by_offset = {
        int(item["cache_instruction_offset"]): item for item in required_values
    }
    result = []
    metadata_sha256 = hashlib.sha256(metadata).hexdigest()
    for event in events:
        if event.kind != "fault_point":
            continue
        requirement = required_by_offset.get(event.cache_instruction_offset)
        if requirement is None:
            continue
        access_class = access_classes.get(event.cache_instruction_offset)
        if access_class not in {"read", "write", "read_write"}:
            raise MprojCacheError(
                "MPROJ_FAULT_SCENARIO_ACCESS: decoded access class is missing"
            )
        denial_mode = {
            "read": "deny_read_at_target_page",
            "write": "deny_write_at_target_page",
            "read_write": "deny_read_write_at_target_page",
        }[access_class]
        restart_length = next(
            (
                candidate.restart_sequence_length
                for candidate in events
                if candidate.kind == "restart_sequence"
                and candidate.cache_instruction_offset
                == event.cache_instruction_offset
            ),
            0,
        )
        seed = int(
            stable_digest(
                {
                    "master_seed": master_seed,
                    "fragment_index": fragment_index,
                    "fault_id": requirement["fault_id"],
                }
            )[:16],
            16,
        )
        body = {
            "schema_version": MPROJ_FAULT_SCENARIO_SCHEMA_VERSION,
            "scenario_suite_version": MPROJ_FAULT_SCENARIO_SUITE_VERSION,
            "fragment_index": fragment_index,
            "decision_id": decision_id,
            "key": key.as_record(),
            "fault_id": str(requirement["fault_id"]),
            "guest_pc": f"0x{event.guest_pc:x}",
            "cache_instruction_offset": event.cache_instruction_offset,
            "access_class": access_class,
            "denial_mode": denial_mode,
            "protection_transition": "immediately_before_exact_decoded_instruction",
            "adjust_register": event.adjust_register,
            "adjust_offset": event.adjust_offset,
            "restart_sequence_length": restart_length,
            "metadata_sha256": metadata_sha256,
            "deterministic_seed": seed,
            "materialization_recipe_id": "unbound",
            "materialization_mode": "uniform_bounded",
            "materialization_pointer_register": None,
            "materialization_register_value": "0x00000000",
            "materialization_memory_word": "0x00000000",
        }
        result.append(
            MprojFaultScenario(
                fragment_index=fragment_index,
                decision_id=decision_id,
                key=key,
                fault_id=str(requirement["fault_id"]),
                guest_pc=event.guest_pc,
                cache_instruction_offset=event.cache_instruction_offset,
                access_class=access_class,
                denial_mode=denial_mode,
                adjust_register=event.adjust_register,
                adjust_offset=event.adjust_offset,
                restart_sequence_length=restart_length,
                metadata_sha256=metadata_sha256,
                deterministic_seed=seed,
                materialization_recipe_id="unbound",
                materialization_mode="uniform_bounded",
                materialization_pointer_register=None,
                materialization_register_value=0,
                materialization_memory_word=0,
                scenario_id=stable_digest(body),
            )
        )
    if len(result) != len(required_by_offset):
        raise MprojCacheError(
            "MPROJ_FAULT_SCENARIO_METADATA: required fault site is not decoded"
        )
    return tuple(sorted(result, key=lambda item: item.cache_instruction_offset))


def mproj_fault_scenario_suite_id(
    scenarios: Iterable[MprojFaultScenario],
) -> str:
    tuple(scenarios)
    return stable_digest(
        {
            "schema_version": MPROJ_FAULT_SCENARIO_SCHEMA_VERSION,
            "scenario_suite_version": MPROJ_FAULT_SCENARIO_SUITE_VERSION,
            "generation_policy": (
                "one_exact_protection_transition_per_decoded_site_with_"
                "deterministic_reachability_materialization"
            ),
        }
    )

"""Hash-bound Mproj helper, resolver, return, and runtime-slot contracts."""

from __future__ import annotations

import copy
import hashlib
from collections.abc import Iterable, Mapping
from dataclasses import dataclass, replace
from functools import lru_cache
from pathlib import Path
from typing import Any

from .io import stable_digest
from .mproj_bridge import MprojCache, MprojCacheError
from .mproj_dispatcher import MprojDispatchKey, MprojIsaState
from .mproj_verification_ir import MprojCutpointKind


MPROJ_RUNTIME_CONTRACT_SCHEMA_VERSION = 1
MPROJ_RUNTIME_CONTRACT_VERSION = (
    "typed-hash-bound-runtime-contract-v6-state-bound-return"
)
_RUNTIME_CONTEXT_BASE_ROLES = {
    "x20": "x20_context",
    "x24": "x24_context",
    "x25": "x25_context",
    "x26": "x26_context",
    "x27": "x27_context",
}
_RUNTIME_CONTEXT_ROLE_OFFSETS = {
    "x20_context": 0,
    "x24_context": 0x1000,
    "x25_context": 0x2000,
    "x26_context": 0x3000,
    "x27_context": 0x4000,
}
_RUNTIME_CONTEXT_IMAGE_SIZE = 0x1_0000
_RUNTIME_SLOT_SEMANTIC_SOURCES = {
    "guest_gpr",
    "guest_flags",
    "guest_fpscr",
    "vector_spill",
    "guest_pc",
    "stack_tls",
    "dispatch_key",
    "native_return_sentinel",
    "ras_pointer_or_entry",
    "helper_scratch",
    "opaque_runtime_token",
}


@dataclass(frozen=True, slots=True)
class MprojImmutableLiteralContract:
    """Hash-bound architectural value for a compiled-away source literal."""

    source_sha256: str
    source_effect_id: str
    guest_pc: int
    isa_state: str
    architectural_pc: int
    literal_address: int
    literal_bytes: bytes
    relocation_interpretation: dict[str, Any]
    destination_register: str
    materialization_kind: str
    addend: int
    resulting_guest_value: int
    contract_version: str
    contract_id: str

    @classmethod
    def create(
        cls,
        *,
        source_sha256: str,
        source_effect_id: str,
        guest_pc: int,
        isa_state: str,
        architectural_pc: int,
        literal_address: int,
        literal_bytes: bytes,
        relocation_interpretation: Mapping[str, Any],
        destination_register: str,
        materialization_kind: str,
        addend: int,
        resulting_guest_value: int,
    ) -> "MprojImmutableLiteralContract":
        if (
            len(source_sha256) != 64
            or len(source_effect_id) != 64
            or isa_state not in {"arm", "thumb"}
            or not 0 <= guest_pc < 0x1_0000_0000
            or not 0 <= architectural_pc < 0x1_0000_0000
            or not 0 <= literal_address < 0x1_0000_0000
            or len(literal_bytes) not in {1, 2, 4, 8, 16}
            or not destination_register
            or materialization_kind not in {
                "literal_value",
                "pc_relative_address",
            }
            or not 0 <= resulting_guest_value < (1 << (8 * len(literal_bytes)))
        ):
            raise MprojCacheError("MPROJ_LITERAL_CONTRACT: invalid value contract")
        relocation = copy.deepcopy(dict(relocation_interpretation))
        body = {
            "schema_version": MPROJ_RUNTIME_CONTRACT_SCHEMA_VERSION,
            "contract_version": MPROJ_RUNTIME_CONTRACT_VERSION,
            "kind": "immutable_literal_address_materialization",
            "source_sha256": source_sha256,
            "source_effect_id": source_effect_id,
            "guest_pc": f"0x{guest_pc:x}",
            "isa_state": isa_state,
            "architectural_pc": f"0x{architectural_pc:x}",
            "literal_address": f"0x{literal_address:x}",
            "literal_bytes": literal_bytes.hex(),
            "relocation_interpretation": relocation,
            "destination_register": destination_register,
            "materialization_kind": materialization_kind,
            "addend": addend,
            "resulting_guest_value": f"0x{resulting_guest_value:x}",
        }
        return cls(
            source_sha256,
            source_effect_id,
            guest_pc,
            isa_state,
            architectural_pc,
            literal_address,
            bytes(literal_bytes),
            relocation,
            destination_register,
            materialization_kind,
            addend,
            resulting_guest_value,
            MPROJ_RUNTIME_CONTRACT_VERSION,
            stable_digest(body),
        )

    def as_record(self) -> dict[str, Any]:
        return {
            "side": "architectural_contract",
            "schema_version": MPROJ_RUNTIME_CONTRACT_SCHEMA_VERSION,
            "contract_version": self.contract_version,
            "kind": "immutable_literal_address_materialization",
            "source_sha256": self.source_sha256,
            "source_effect_id": self.source_effect_id,
            "guest_pc": f"0x{self.guest_pc:x}",
            "isa_state": self.isa_state,
            "architectural_pc": f"0x{self.architectural_pc:x}",
            "literal_address": f"0x{self.literal_address:x}",
            "literal_bytes": self.literal_bytes.hex(),
            "relocation_interpretation": copy.deepcopy(
                self.relocation_interpretation
            ),
            "destination_register": self.destination_register,
            "materialization_kind": self.materialization_kind,
            "addend": self.addend,
            "resulting_guest_value": f"0x{self.resulting_guest_value:x}",
            "contract_id": self.contract_id,
        }

    @classmethod
    def from_record(
        cls, record: Mapping[str, Any]
    ) -> "MprojImmutableLiteralContract":
        try:
            current = cls.create(
                source_sha256=str(record["source_sha256"]),
                source_effect_id=str(record["source_effect_id"]),
                guest_pc=int(str(record["guest_pc"]), 0),
                isa_state=str(record["isa_state"]),
                architectural_pc=int(str(record["architectural_pc"]), 0),
                literal_address=int(str(record["literal_address"]), 0),
                literal_bytes=bytes.fromhex(str(record["literal_bytes"])),
                relocation_interpretation=record["relocation_interpretation"],
                destination_register=str(record["destination_register"]),
                materialization_kind=str(record["materialization_kind"]),
                addend=int(record["addend"]),
                resulting_guest_value=int(
                    str(record["resulting_guest_value"]), 0
                ),
            )
            contract_version = str(record["contract_version"])
            if contract_version not in {
                "typed-hash-bound-runtime-contract-v3-literals",
                MPROJ_RUNTIME_CONTRACT_VERSION,
            }:
                raise ValueError("unsupported immutable-literal contract version")
            value = replace(
                current,
                contract_version=contract_version,
                contract_id=str(record["contract_id"]),
            )
        except (KeyError, TypeError, ValueError) as error:
            raise MprojCacheError(
                "MPROJ_LITERAL_CONTRACT: invalid record"
            ) from error
        canonical = value.as_record()
        identity_body = {
            key: item
            for key, item in canonical.items()
            if key not in {"side", "contract_id"}
        }
        if (
            stable_digest(identity_body) != value.contract_id
            or canonical != dict(record)
        ):
            raise MprojCacheError(
                "MPROJ_LITERAL_CONTRACT: record identity is stale"
            )
        return value

@dataclass(frozen=True, slots=True)
class MprojRuntimeSlotContract:
    runtime_sha256: str
    base_register_role: str
    offset: int
    width: int
    access_class: str
    semantic_source: str
    use_chain_digest: str
    effects: tuple[str, ...]
    contract_id: str

    @classmethod
    def create(
        cls,
        *,
        runtime_sha256: str,
        base_register_role: str,
        offset: int,
        width: int,
        access_class: str,
        semantic_source: str,
        use_chain_digest: str,
        effects: Iterable[str],
    ) -> "MprojRuntimeSlotContract":
        if (
            len(runtime_sha256) != 64
            or any(value not in "0123456789abcdef" for value in runtime_sha256)
            or base_register_role not in _RUNTIME_CONTEXT_BASE_ROLES.values()
            or width not in {1, 2, 4, 8, 16}
            or access_class not in {"read", "write", "read_write"}
            or semantic_source not in _RUNTIME_SLOT_SEMANTIC_SOURCES
            or len(use_chain_digest) != 64
            or any(value not in "0123456789abcdef" for value in use_chain_digest)
        ):
            raise MprojCacheError("MPROJ_RUNTIME_SLOT_CONTRACT: invalid slot")
        effect_values = tuple(sorted(set(str(value) for value in effects)))
        body = {
            "schema_version": MPROJ_RUNTIME_CONTRACT_SCHEMA_VERSION,
            "contract_version": MPROJ_RUNTIME_CONTRACT_VERSION,
            "runtime_sha256": runtime_sha256,
            "base_register_role": base_register_role,
            "offset": offset,
            "width": width,
            "access_class": access_class,
            "semantic_source": semantic_source,
            "use_chain_digest": use_chain_digest,
            "effects": list(effect_values),
        }
        return cls(
            runtime_sha256,
            base_register_role,
            offset,
            width,
            access_class,
            semantic_source,
            use_chain_digest,
            effect_values,
            stable_digest(body),
        )

    def as_record(
        self, *, cache_instruction_offsets: Iterable[int] = ()
    ) -> dict[str, Any]:
        offsets = tuple(sorted(set(int(value) for value in cache_instruction_offsets)))
        if any(value < 0 or value % 4 for value in offsets):
            raise MprojCacheError(
                "MPROJ_RUNTIME_SLOT_CONTRACT: invalid cache instruction offset"
            )
        return {
            "side": "architectural_contract",
            "schema_version": MPROJ_RUNTIME_CONTRACT_SCHEMA_VERSION,
            "contract_version": MPROJ_RUNTIME_CONTRACT_VERSION,
            "kind": "runtime_context_slot",
            "runtime_sha256": self.runtime_sha256,
            "base_register_role": self.base_register_role,
            "offset": self.offset,
            "width": self.width,
            "access_class": self.access_class,
            "semantic_source": self.semantic_source,
            "use_chain_digest": self.use_chain_digest,
            "effects": list(self.effects),
            "cache_instruction_offsets": list(offsets),
            "contract_id": self.contract_id,
        }

    @classmethod
    def from_record(cls, record: Mapping[str, Any]) -> "MprojRuntimeSlotContract":
        try:
            value = cls.create(
                runtime_sha256=str(record["runtime_sha256"]),
                base_register_role=str(record["base_register_role"]),
                offset=int(record["offset"]),
                width=int(record["width"]),
                access_class=str(record["access_class"]),
                semantic_source=str(record["semantic_source"]),
                use_chain_digest=str(record["use_chain_digest"]),
                effects=record.get("effects", ()),
            )
            offsets = tuple(
                int(item) for item in record.get("cache_instruction_offsets", ())
            )
        except (KeyError, TypeError, ValueError) as error:
            raise MprojCacheError(
                "MPROJ_RUNTIME_SLOT_CONTRACT: invalid record"
            ) from error
        if (
            record.get("schema_version") != MPROJ_RUNTIME_CONTRACT_SCHEMA_VERSION
            or record.get("contract_version") != MPROJ_RUNTIME_CONTRACT_VERSION
            or record.get("kind") != "runtime_context_slot"
            or record.get("contract_id") != value.contract_id
            or any(item < 0 or item % 4 for item in offsets)
            or tuple(sorted(set(offsets))) != offsets
        ):
            raise MprojCacheError(
                "MPROJ_RUNTIME_SLOT_CONTRACT_IDENTITY: stale or invalid record"
            )
        return value


def build_mproj_readonly_runtime_slot_records(
    *,
    cache: MprojCache,
    fragment_index: int,
    runtime_sha256: str,
    cache_start: int,
    cache_end: int,
) -> tuple[dict[str, Any], ...]:
    """Recover exact direct context loads as opaque-token slot contracts.

    This first slot level admits no writes, indexing, writeback, atomics, or
    inferred architectural meaning.  The translated instruction itself is
    the complete use chain for the opaque token; later architectural behavior
    remains subject to ordinary differential comparison.
    """

    import capstone

    from .mproj_memory_events import cache_memory_events

    if not 0 <= fragment_index < len(cache.fragments):
        raise MprojCacheError("MPROJ_RUNTIME_SLOT_RECOVERY: fragment is invalid")
    fragment = cache.fragments[fragment_index]
    fragment_start = fragment.code_offset_instructions * 4
    fragment_end = fragment_start + len(fragment.code)
    if (
        cache_start < fragment_start
        or cache_end > fragment_end
        or cache_end <= cache_start
        or cache_start % 4
        or cache_end % 4
    ):
        raise MprojCacheError("MPROJ_RUNTIME_SLOT_RECOVERY: range is invalid")
    decoder = capstone.Cs(
        capstone.CS_ARCH_ARM64, capstone.CS_MODE_LITTLE_ENDIAN
    )
    decoder.detail = True
    result: list[dict[str, Any]] = []
    instructions = tuple(decoder.disasm(fragment.code, fragment_start))
    # Slot and scratch-token recovery currently proves only a single basic
    # block. Reject branches, including backedges, before authorizing any load:
    # a later backedge can change even a load preceding the branch.
    if any(
        _runtime_slot_control_flow(instruction)
        for instruction in instructions
        if cache_start <= int(instruction.address) < cache_end
    ):
        return ()
    base_adjustments = _runtime_slot_context_base_adjustments(
        instructions=instructions,
        cache_start=cache_start,
        cache_end=cache_end,
    )
    for instruction_index, instruction in enumerate(instructions):
        instruction_offset = int(instruction.address)
        if not cache_start <= instruction_offset < cache_end:
            continue
        events = cache_memory_events(instruction)
        if not events:
            continue
        memory_events = tuple(
            event
            for event in events
            if str(event.get("cache_base")) in _RUNTIME_CONTEXT_BASE_ROLES
        )
        if len(memory_events) != len(events):
            continue
        destinations = _runtime_slot_load_destinations(instruction)
        writeback_delta = _runtime_slot_writeback_delta(
            instruction=instruction,
            events=memory_events,
            destinations=destinations,
        )
        if (
            any(event.get("access_class") != "read" for event in memory_events)
            or any(event.get("cache_index") is not None for event in memory_events)
            or any(event.get("semantic_kind") != "ordinary" for event in memory_events)
            or writeback_delta is None
        ):
            continue
        if (
            len(destinations) != len(memory_events)
            or any(
                _runtime_slot_register(name) not in {"x16", "x17"}
                for name in destinations
            )
        ):
            continue
        relative_offset = instruction_offset - fragment_start
        suboffset = 0
        for event, destination in zip(memory_events, destinations):
            width = int(event["access_size"])
            base = str(event["cache_base"])
            role = _RUNTIME_CONTEXT_BASE_ROLES[base]
            entry_base_adjustment = base_adjustments[instruction_offset][role]
            if entry_base_adjustment is None:
                suboffset += width
                continue
            slot_offset = (
                entry_base_adjustment
                + int(event["cache_displacement"])
                + suboffset
            )
            materialized_offset = _RUNTIME_CONTEXT_ROLE_OFFSETS[role] + slot_offset
            if (
                materialized_offset < 0
                or materialized_offset + width > _RUNTIME_CONTEXT_IMAGE_SIZE
            ):
                suboffset += width
                continue
            use_chain = {
                "version": "direct-readonly-opaque-runtime-slot-v1",
                "cache_sha256": cache.sha256,
                "fragment_index": fragment_index,
                "instruction_offset": relative_offset,
                "instruction_bytes": bytes(instruction.bytes).hex(),
                "event_subordinal": int(event["cache_event_subordinal"]),
                "destination_register": destination,
                "entry_base_adjustment": entry_base_adjustment,
                "consumers": _runtime_slot_use_chain(
                    instructions=instructions,
                    producer_index=instruction_index,
                    register=destination,
                    fragment_start=fragment_start,
                    cache_end=cache_end,
                ),
            }
            contract = MprojRuntimeSlotContract.create(
                runtime_sha256=runtime_sha256,
                base_register_role=role,
                offset=slot_offset,
                width=width,
                access_class="read",
                semantic_source="opaque_runtime_token",
                use_chain_digest=stable_digest(use_chain),
                effects=(
                    f"private_scratch_write:{destination}",
                    *(
                        (f"private_base_writeback:{base}:+{writeback_delta}",)
                        if writeback_delta
                        else ()
                    ),
                ),
            )
            result.append(
                contract.as_record(
                    cache_instruction_offsets=(instruction_offset,)
                )
            )
            suboffset += width
    return tuple(result)


def _runtime_slot_load_destinations(instruction: Any) -> tuple[str, ...]:
    """Return explicit load destinations, excluding the memory base/index."""

    import capstone

    names = []
    for operand in instruction.operands:
        if operand.type == capstone.CS_OP_MEM:
            break
        if operand.type != capstone.CS_OP_REG:
            continue
        name = instruction.reg_name(operand.reg).lower()
        if name:
            names.append(name)
    return tuple(names)


def _runtime_slot_writeback_delta(
    *,
    instruction: Any,
    events: tuple[dict[str, Any], ...],
    destinations: tuple[str, ...],
) -> int | None:
    """Admit no writeback except the pinned x24 pair-load cursor step."""

    import capstone

    if not any(bool(event.get("cache_writeback")) for event in events):
        return 0
    if (
        instruction.mnemonic.lower() != "ldp"
        or tuple(_runtime_slot_register(item) for item in destinations)
        != ("x16", "x17")
        or len(events) != 2
        or any(event.get("cache_base") != "x24" for event in events)
        or tuple(int(event.get("access_size", 0)) for event in events) != (4, 4)
    ):
        return None
    immediates = tuple(
        int(operand.imm)
        for operand in instruction.operands
        if operand.type == capstone.CS_OP_IMM
    )
    return 8 if immediates == (8,) else None


def _runtime_slot_control_flow(instruction: Any) -> bool:
    return any(
        instruction.group_name(group) in {"jump", "call", "ret", "return", "int"}
        for group in instruction.groups
    )


def _runtime_slot_context_base_adjustments(
    *,
    instructions: tuple[Any, ...],
    cache_start: int,
    cache_end: int,
) -> dict[int, dict[str, int | None]]:
    """Track exact private-base cursor state and poison unknown writes."""

    import capstone

    from .mproj_memory_events import cache_memory_events

    adjustments: dict[str, int | None] = {
        role: 0 for role in _RUNTIME_CONTEXT_BASE_ROLES.values()
    }
    result: dict[int, dict[str, int | None]] = {}
    for instruction in instructions:
        address = int(instruction.address)
        if not cache_start <= address < cache_end:
            continue
        result[address] = dict(adjustments)
        events = cache_memory_events(instruction)
        destinations = _runtime_slot_load_destinations(instruction)
        writeback_delta = _runtime_slot_writeback_delta(
            instruction=instruction,
            events=events,
            destinations=destinations,
        ) if events else 0
        try:
            _, raw_writes = instruction.regs_access()
        except (AttributeError, capstone.CsError):
            raw_writes = ()
            adjustments = {role: None for role in adjustments}
        written_bases = {
            _runtime_slot_register(instruction.reg_name(value))
            for value in raw_writes
            if _runtime_slot_register(instruction.reg_name(value))
            in _RUNTIME_CONTEXT_BASE_ROLES
        }
        event_bases = {str(event.get("cache_base")) for event in events}
        for base in written_bases:
            role = _RUNTIME_CONTEXT_BASE_ROLES[base]
            if (
                writeback_delta
                and writeback_delta > 0
                and event_bases == {base}
                and adjustments[role] is not None
            ):
                adjustments[role] += writeback_delta
            else:
                adjustments[role] = None
    return result


def _runtime_slot_use_chain(
    *,
    instructions: tuple[Any, ...],
    producer_index: int,
    register: str,
    fragment_start: int,
    cache_end: int,
) -> list[dict[str, Any]]:
    """Bind scratch consumers through the first overwrite or unit boundary."""

    import capstone

    target = _runtime_slot_register(register)
    consumers: list[dict[str, Any]] = []
    for instruction in instructions[producer_index + 1:]:
        address = int(instruction.address)
        if address >= cache_end:
            break
        if _runtime_slot_control_flow(instruction):
            raise MprojCacheError(
                "MPROJ_RUNTIME_SLOT_RECOVERY: control flow in scratch use chain"
            )
        try:
            raw_reads, raw_writes = instruction.regs_access()
        except (AttributeError, capstone.CsError):
            raise MprojCacheError(
                "MPROJ_RUNTIME_SLOT_RECOVERY: use chain is unavailable"
            )
        reads = {
            _runtime_slot_register(instruction.reg_name(value))
            for value in raw_reads
        }
        writes = {
            _runtime_slot_register(instruction.reg_name(value))
            for value in raw_writes
        }
        if target in reads or target in writes:
            consumers.append(
                {
                    "instruction_offset": address - fragment_start,
                    "instruction_bytes": bytes(instruction.bytes).hex(),
                    "reads_token": target in reads,
                    "overwrites_token": target in writes,
                }
            )
        if target in writes:
            break
    return consumers


def _runtime_slot_register(name: str) -> str:
    """Normalize W/X aliases for private scratch use-chain tracking."""

    value = str(name).lower()
    if len(value) >= 2 and value[0] in {"w", "x"} and value[1:].isdigit():
        return f"x{int(value[1:])}"
    return value


@dataclass(frozen=True, slots=True)
class MprojRuntimeRegisterContract:
    """Bind one private cache register to an architectural state component."""

    cache_sha256: str
    runtime_sha256: str
    owner_fragment_index: int
    register_name: str
    semantic_source: str
    materialization: str
    dematerialization: str
    use_chain_digest: str
    instruction_offsets: tuple[int, ...]
    contract_id: str

    @classmethod
    def create(
        cls,
        *,
        cache_sha256: str,
        runtime_sha256: str,
        owner_fragment_index: int,
        register_name: str,
        semantic_source: str,
        materialization: str,
        dematerialization: str,
        use_chain_digest: str,
        instruction_offsets: Iterable[int],
    ) -> "MprojRuntimeRegisterContract":
        offsets = tuple(sorted(set(int(value) for value in instruction_offsets)))
        if (
            len(cache_sha256) != 64
            or len(runtime_sha256) != 64
            or len(use_chain_digest) != 64
            or owner_fragment_index < 0
            or register_name != "x19"
            or semantic_source != "guest_cpsr_q_sticky"
            or materialization != "cpsr_q_to_boolean"
            or dematerialization != "boolean_to_cpsr_q"
            or not offsets
            or any(value < 0 or value % 4 for value in offsets)
        ):
            raise MprojCacheError(
                "MPROJ_RUNTIME_REGISTER_CONTRACT: invalid semantic register"
            )
        body = {
            "schema_version": MPROJ_RUNTIME_CONTRACT_SCHEMA_VERSION,
            "contract_version": MPROJ_RUNTIME_CONTRACT_VERSION,
            "kind": "runtime_register_semantic_projection",
            "cache_sha256": cache_sha256,
            "runtime_sha256": runtime_sha256,
            "owner_fragment_index": owner_fragment_index,
            "register_name": register_name,
            "semantic_source": semantic_source,
            "materialization": materialization,
            "dematerialization": dematerialization,
            "use_chain_digest": use_chain_digest,
            "instruction_offsets": list(offsets),
        }
        return cls(
            cache_sha256,
            runtime_sha256,
            owner_fragment_index,
            register_name,
            semantic_source,
            materialization,
            dematerialization,
            use_chain_digest,
            offsets,
            stable_digest(body),
        )

    def as_record(self) -> dict[str, Any]:
        return {
            "side": "architectural_contract",
            "schema_version": MPROJ_RUNTIME_CONTRACT_SCHEMA_VERSION,
            "contract_version": MPROJ_RUNTIME_CONTRACT_VERSION,
            "kind": "runtime_register_semantic_projection",
            "cache_sha256": self.cache_sha256,
            "runtime_sha256": self.runtime_sha256,
            "owner_fragment_index": self.owner_fragment_index,
            "register_name": self.register_name,
            "semantic_source": self.semantic_source,
            "materialization": self.materialization,
            "dematerialization": self.dematerialization,
            "use_chain_digest": self.use_chain_digest,
            "instruction_offsets": list(self.instruction_offsets),
            "contract_id": self.contract_id,
        }

    @classmethod
    def from_record(
        cls, record: Mapping[str, Any]
    ) -> "MprojRuntimeRegisterContract":
        try:
            value = cls.create(
                cache_sha256=str(record["cache_sha256"]),
                runtime_sha256=str(record["runtime_sha256"]),
                owner_fragment_index=int(record["owner_fragment_index"]),
                register_name=str(record["register_name"]),
                semantic_source=str(record["semantic_source"]),
                materialization=str(record["materialization"]),
                dematerialization=str(record["dematerialization"]),
                use_chain_digest=str(record["use_chain_digest"]),
                instruction_offsets=record["instruction_offsets"],
            )
        except (KeyError, TypeError, ValueError) as error:
            raise MprojCacheError(
                "MPROJ_RUNTIME_REGISTER_CONTRACT: invalid record"
            ) from error
        if value.as_record() != dict(record):
            raise MprojCacheError(
                "MPROJ_RUNTIME_REGISTER_CONTRACT: record identity is stale"
            )
        return value


@dataclass(frozen=True, slots=True)
class MprojHelperEntryContract:
    edge_id: str
    key: MprojDispatchKey
    target_code_offset: int
    target_code_sha256: str
    source_control_effect_id: str
    source_exit_set_digest: str
    pairing_rule: str
    side_effect_free_before_entry: bool
    stop_rule: str
    contract_id: str

    @classmethod
    def create(
        cls,
        *,
        cache_sha256: str,
        source_sha256: str,
        runtime_sha256: str,
        edge_id: str,
        key: MprojDispatchKey,
        target_code_offset: int,
        target_code_sha256: str,
        source_control_effect_id: str,
        source_exit_set_digest: str,
    ) -> "MprojHelperEntryContract":
        if (
            len(source_control_effect_id) != 64
            or len(source_exit_set_digest) != 64
        ):
            raise MprojCacheError(
                "MPROJ_HELPER_CONTRACT: source pairing identity is invalid"
            )
        body = {
            "schema_version": MPROJ_RUNTIME_CONTRACT_SCHEMA_VERSION,
            "contract_version": MPROJ_RUNTIME_CONTRACT_VERSION,
            "cache_sha256": cache_sha256,
            "source_sha256": source_sha256,
            "runtime_sha256": runtime_sha256,
            "edge_id": edge_id,
            "key": key.as_record(),
            "target_code_offset": target_code_offset,
            "target_code_sha256": target_code_sha256,
            "source_control_effect_id": source_control_effect_id,
            "source_exit_set_digest": source_exit_set_digest,
            "pairing_rule": "unique_declared_helper_edge_and_unique_source_direct_call",
            "side_effect_free_before_entry": True,
            "stop_rule": "after_decoded_edge_before_target_instruction",
        }
        return cls(
            edge_id,
            key,
            target_code_offset,
            target_code_sha256,
            source_control_effect_id,
            source_exit_set_digest,
            "unique_declared_helper_edge_and_unique_source_direct_call",
            True,
            "after_decoded_edge_before_target_instruction",
            stable_digest(body),
        )


@dataclass(frozen=True, slots=True)
class MprojResolverContract:
    edge_id: str
    source_origin: int
    target_keys: tuple[MprojDispatchKey, ...]
    resolver_path: str
    contract_id: str

    @classmethod
    def create(
        cls,
        *,
        edge_id: str,
        source_origin: int,
        target_keys: Iterable[MprojDispatchKey],
        resolver_path: str,
    ) -> "MprojResolverContract":
        keys = tuple(
            sorted(
                set(target_keys),
                key=lambda item: (
                    item.guest_pc,
                    item.isa_state.value,
                    item.bindings_index,
                ),
            )
        )
        body = {
            "schema_version": MPROJ_RUNTIME_CONTRACT_SCHEMA_VERSION,
            "contract_version": MPROJ_RUNTIME_CONTRACT_VERSION,
            "edge_id": edge_id,
            "source_origin": f"0x{source_origin:x}",
            "target_keys": [item.as_record() for item in keys],
            "resolver_path": resolver_path,
        }
        return cls(
            edge_id,
            source_origin,
            keys,
            resolver_path,
            stable_digest(body),
        )


@dataclass(frozen=True, slots=True)
class MprojExitContract:
    cutpoint_kind: MprojCutpointKind
    key: MprojDispatchKey
    edge_id: str
    target_kind: str
    target_code_offset: int
    target_code_sha256: str
    stop_rule: str
    source_sha256: str
    cache_sha256: str
    runtime_sha256: str
    contract_id: str

    @classmethod
    def create(
        cls,
        *,
        cutpoint_kind: MprojCutpointKind,
        key: MprojDispatchKey,
        edge_id: str,
        target_kind: str,
        target_code_offset: int,
        target_code_sha256: str,
        stop_rule: str,
        source_sha256: str,
        cache_sha256: str,
        runtime_sha256: str,
    ) -> "MprojExitContract":
        body = {
            "schema_version": MPROJ_RUNTIME_CONTRACT_SCHEMA_VERSION,
            "contract_version": MPROJ_RUNTIME_CONTRACT_VERSION,
            "cutpoint_kind": cutpoint_kind.value,
            "key": key.as_record(),
            "edge_id": edge_id,
            "target_kind": target_kind,
            "target_code_offset": target_code_offset,
            "target_code_sha256": target_code_sha256,
            "stop_rule": stop_rule,
            "source_sha256": source_sha256,
            "cache_sha256": cache_sha256,
            "runtime_sha256": runtime_sha256,
        }
        return cls(
            cutpoint_kind,
            key,
            edge_id,
            target_kind,
            target_code_offset,
            target_code_sha256,
            stop_rule,
            source_sha256,
            cache_sha256,
            runtime_sha256,
            stable_digest(body),
        )


@dataclass(frozen=True, slots=True)
class MprojRuntimeContractRegistry:
    cache_sha256: str
    source_sha256: str
    runtime_sha256: str
    helper_entries_by_edge: dict[str, MprojHelperEntryContract]
    native_returns_by_edge: dict[str, MprojExitContract]
    resolver_contracts_by_edge: dict[str, MprojResolverContract]
    slot_contracts_by_id: dict[str, MprojRuntimeSlotContract]
    register_contracts_by_fragment: dict[
        int, tuple[MprojRuntimeRegisterContract, ...]
    ]
    registry_id: str

    @classmethod
    def build_for_units(
        cls,
        *,
        cache: MprojCache,
        source_sha256: str,
        runtime_sha256: str,
        decisions_by_fragment: Mapping[int, Mapping[str, Any]],
        source_effects_by_fragment: Mapping[int, tuple[dict[str, Any], ...]],
        source_boundaries: frozenset[tuple[int, MprojIsaState]] = frozenset(),
    ) -> "MprojRuntimeContractRegistry":
        """Build only explicitly declared, uniquely keyed runtime contracts."""

        helpers: dict[str, MprojHelperEntryContract] = {}
        native_returns: dict[str, MprojExitContract] = {}
        resolvers: dict[str, MprojResolverContract] = {}
        slots: dict[str, MprojRuntimeSlotContract] = {}
        registers: dict[int, tuple[MprojRuntimeRegisterContract, ...]] = {}
        for fragment_index, decision in decisions_by_fragment.items():
            effects = source_effects_by_fragment.get(fragment_index, ())
            if not effects:
                continue
            control_effects = [
                item for item in effects if item.get("control_flow") is not None
            ]
            exits = tuple(
                (decision.get("dependencies") or {}).get("cfg", {}).get(
                    "required_exits", ()
                )
            )
            entry_record = decision.get("key") or {}
            helper_exits = tuple(
                item
                for item in exits
                if item.get("target_kind") == "declared_cache_runtime_helper"
            )
            source_direct_calls = tuple(
                item
                for item in control_effects
                if (item.get("control_flow") or {}).get("kind") == "direct_call"
                and isinstance(
                    (item.get("control_flow") or {}).get("target_guest_pc"), int
                )
            )
            source_returns = tuple(
                item
                for item in control_effects
                if (item.get("control_flow") or {}).get("kind")
                == "indirect_return"
            )
            state_bound_return_key = (
                _canonical_state_bound_return_key(cache, entry_record)
                if len(source_returns) == 1
                else None
            )
            source_indirects = tuple(
                item
                for item in control_effects
                if (item.get("control_flow") or {}).get("kind")
                in {"indirect_branch", "indirect_call"}
            )
            finite_resolver_key = (
                _canonical_finite_resolver_key(
                    cache,
                    entry_record,
                    source_boundaries=source_boundaries,
                )
                if source_indirects
                else None
            )
            has_indirect_resolver_exit = any(
                item.get("target_kind") == "declared_indirect_resolver"
                for item in exits
            )
            has_native_return_exit = any(
                item.get("target_kind") == "runtime_native_return_boundary"
                for item in exits
            )
            exit_set_digest = stable_digest(list(exits))
            for required_exit in exits:
                target_kind = str(required_exit.get("target_kind", ""))
                edge_id = str(required_exit.get("edge_id", ""))
                if len(edge_id) != 64:
                    continue
                if target_kind == "runtime_native_return_boundary":
                    keys = required_exit.get("architectural_return_keys") or ()
                    try:
                        key = (
                            _dispatch_key_from_record(keys[0])
                            if len(keys) == 1
                            else state_bound_return_key
                        )
                    except (KeyError, TypeError, ValueError):
                        continue
                    if key is None:
                        continue
                    target = _cache_target_for_key(cache, key)
                    if target is None:
                        continue
                    target_offset, target_hash = target
                    native_returns[edge_id] = MprojExitContract.create(
                        cutpoint_kind=MprojCutpointKind.NATIVE_RETURN,
                        key=key,
                        edge_id=edge_id,
                        target_kind=target_kind,
                        target_code_offset=target_offset,
                        target_code_sha256=target_hash,
                        stop_rule=(
                            "at_state_bound_architectural_ras_return_target"
                            if not keys
                            else "at_unique_architectural_ras_return_boundary"
                        ),
                        source_sha256=source_sha256,
                        cache_sha256=cache.sha256,
                        runtime_sha256=runtime_sha256,
                    )
                    continue
                if target_kind == "validated_runtime_prefix_boundary":
                    try:
                        target_keys = tuple(
                            _dispatch_key_from_record(item)
                            for item in required_exit.get("finite_target_keys", ())
                        )
                    except (KeyError, TypeError, ValueError):
                        continue
                    if (
                        not target_keys
                        and has_native_return_exit
                        and state_bound_return_key is not None
                    ):
                        target_keys = (state_bound_return_key,)
                    if (
                        not target_keys
                        and has_indirect_resolver_exit
                        and finite_resolver_key is not None
                    ):
                        target_keys = (finite_resolver_key,)
                    if not target_keys:
                        continue
                    resolvers[edge_id] = MprojResolverContract.create(
                        edge_id=edge_id,
                        source_origin=int(required_exit.get("source_origin", 0)),
                        target_keys=target_keys,
                        resolver_path=(
                            "state_bound_return_target_v1"
                            if has_native_return_exit
                            and not required_exit.get("finite_target_keys")
                            else "finite_cached_resolver_miss_v1"
                            if has_indirect_resolver_exit
                            and not required_exit.get("finite_target_keys")
                            else str(
                                required_exit.get(
                                    "resolver_path", "declared_finite_set"
                                )
                            )
                        ),
                    )
                    continue
                if target_kind == "declared_indirect_resolver":
                    if finite_resolver_key is None:
                        continue
                    try:
                        source_origin = int(
                            str(source_indirects[0]["guest_pc"]), 0
                        )
                    except (KeyError, TypeError, ValueError):
                        continue
                    resolvers[edge_id] = MprojResolverContract.create(
                        edge_id=edge_id,
                        source_origin=source_origin,
                        target_keys=(finite_resolver_key,),
                        resolver_path="finite_cached_resolver_hit_v1",
                    )
                    continue
                try:
                    target_offset = int(required_exit["target_code_offset"])
                    target_hash = str(required_exit["target_code_sha256"])
                except (KeyError, TypeError, ValueError):
                    continue
                if len(edge_id) != 64 or len(target_hash) != 64:
                    continue
                if target_kind == "declared_cache_runtime_helper":
                    if len(helper_exits) != 1 or len(source_direct_calls) != 1:
                        continue
                    source_control = source_direct_calls[0]
                    control = source_control.get("control_flow") or {}
                    target_pc = control.get("target_guest_pc")
                    source_control_effect_id = str(
                        source_control.get("effect_id", "")
                    )
                    if (
                        not isinstance(target_pc, int)
                        or len(source_control_effect_id) != 64
                    ):
                        continue
                    try:
                        key = MprojDispatchKey(
                            guest_pc=target_pc,
                            isa_state=MprojIsaState(str(entry_record["isa_state"])),
                            bindings_index=int(entry_record["bindings_index"]),
                        )
                    except (KeyError, TypeError, ValueError):
                        continue
                    helpers[edge_id] = MprojHelperEntryContract.create(
                        cache_sha256=cache.sha256,
                        source_sha256=source_sha256,
                        runtime_sha256=runtime_sha256,
                        edge_id=edge_id,
                        key=key,
                        target_code_offset=target_offset,
                        target_code_sha256=target_hash,
                        source_control_effect_id=source_control_effect_id,
                        source_exit_set_digest=exit_set_digest,
                    )
            for raw_slot in (
                (decision.get("dependencies") or {}).get(
                    "runtime_slot_contracts", ()
                )
            ):
                if raw_slot.get("proven") is not True:
                    continue
                try:
                    role = str(raw_slot["base_register_role"])
                    if role not in {"x20_context", "x24_context", "x25_context", "x26_context", "x27_context"}:
                        continue
                    slot = MprojRuntimeSlotContract.create(
                        runtime_sha256=runtime_sha256,
                        base_register_role=role,
                        offset=int(raw_slot["offset"]),
                        width=int(raw_slot["width"]),
                        access_class=str(raw_slot["access_class"]),
                        semantic_source=str(raw_slot["semantic_source"]),
                        use_chain_digest=str(raw_slot["use_chain_digest"]),
                        effects=raw_slot.get("effects", ()),
                    )
                except (KeyError, TypeError, ValueError, MprojCacheError):
                    continue
                slots[slot.contract_id] = slot
            register_contract = _guest_q_register_contract(
                cache=cache,
                runtime_sha256=runtime_sha256,
                fragment_index=fragment_index,
                decision=decision,
                source_effects=effects,
            )
            if register_contract is not None:
                registers[fragment_index] = (register_contract,)
        body = {
            "schema_version": MPROJ_RUNTIME_CONTRACT_SCHEMA_VERSION,
            "contract_version": MPROJ_RUNTIME_CONTRACT_VERSION,
            "cache_sha256": cache.sha256,
            "source_sha256": source_sha256,
            "runtime_sha256": runtime_sha256,
            "helper_contract_ids": sorted(item.contract_id for item in helpers.values()),
            "native_return_contract_ids": sorted(item.contract_id for item in native_returns.values()),
            "resolver_contract_ids": sorted(item.contract_id for item in resolvers.values()),
            "slot_contract_ids": sorted(slots),
            "register_contract_ids": sorted(
                item.contract_id
                for values in registers.values()
                for item in values
            ),
        }
        return cls(
            cache.sha256,
            source_sha256,
            runtime_sha256,
            helpers,
            native_returns,
            resolvers,
            slots,
            registers,
            stable_digest(body),
        )


def _canonical_state_bound_return_key(
    cache: MprojCache, entry_record: Mapping[str, Any]
) -> MprojDispatchKey | None:
    """Choose one stable cached return target in the current binding profile."""

    try:
        entry = _dispatch_key_from_record(entry_record)
    except (KeyError, TypeError, ValueError):
        return None
    candidates = sorted(
        {
            MprojDispatchKey.from_guest_id(
                fragment.guest_id, fragment.bindings_index
            )
            for fragment in cache.fragments
            if fragment.bindings_index == entry.bindings_index
        },
        key=lambda item: (item.guest_pc, item.isa_state.value),
    )
    return next((item for item in candidates if item != entry), None)


def _canonical_finite_resolver_key(
    cache: MprojCache,
    entry_record: Mapping[str, Any],
    *,
    source_boundaries: frozenset[tuple[int, MprojIsaState]],
) -> MprojDispatchKey | None:
    """Choose one exact cached target that is also executable ARM source."""

    try:
        entry = _dispatch_key_from_record(entry_record)
    except (KeyError, TypeError, ValueError):
        return None
    candidates = sorted(
        {
            MprojDispatchKey.from_guest_id(
                fragment.guest_id, fragment.bindings_index
            )
            for fragment in cache.fragments
            if fragment.bindings_index == entry.bindings_index
        },
        key=lambda item: (item.guest_pc, item.isa_state.value),
    )
    return next(
        (
            item
            for item in candidates
            if item != entry
            and (
                not source_boundaries
                or (item.guest_pc, item.isa_state) in source_boundaries
            )
        ),
        None,
    )


def _cache_target_for_key(
    cache: MprojCache, key: MprojDispatchKey
) -> tuple[int, str] | None:
    matches = tuple(
        fragment
        for fragment in cache.fragments
        if MprojDispatchKey.from_guest_id(
            fragment.guest_id, fragment.bindings_index
        )
        == key
    )
    if len(matches) != 1 or len(matches[0].code) < 4:
        return None
    fragment = matches[0]
    return (
        fragment.code_offset_instructions * 4,
        hashlib.sha256(fragment.code[:4]).hexdigest(),
    )


def _guest_q_register_contract(
    *,
    cache: MprojCache,
    runtime_sha256: str,
    fragment_index: int,
    decision: Mapping[str, Any],
    source_effects: Iterable[Mapping[str, Any]],
) -> MprojRuntimeRegisterContract | None:
    """Recognize Mproj's exact sticky ARM CPSR.Q accumulator use-chain."""

    entry_sources = (
        (decision.get("dependencies") or {}).get("entry_register_sources") or {}
    )
    if entry_sources.get("x19") != "bounded_native_context":
        return None
    fragments = getattr(cache, "fragments", ())
    if not 0 <= fragment_index < len(fragments):
        return None

    import capstone

    fragment = fragments[fragment_index]
    fragment_start = int(fragment.code_offset_instructions) * 4
    fragment_end = fragment_start + len(fragment.code)
    return _guest_q_register_contract_for_range(
        cache=cache,
        runtime_sha256=runtime_sha256,
        fragment_index=fragment_index,
        source_effects=source_effects,
        cache_start=fragment_start,
        cache_end=fragment_end,
    )


def build_mproj_unit_guest_q_register_contract(
    *, cache: MprojCache, runtime_sha256: str, unit: Any
) -> MprojRuntimeRegisterContract | None:
    """Recover one exact sticky-Q contract for a legacy unit slice."""

    if (
        getattr(unit, "cache_sha256", None) != cache.sha256
        or getattr(unit, "runtime_sha256", None) != runtime_sha256
    ):
        raise MprojCacheError(
            "MPROJ_RUNTIME_REGISTER_CONTRACT: unit recovery identity differs"
        )
    fragment_index = int(getattr(unit, "owner_fragment_index", -1))
    fragments = getattr(cache, "fragments", ())
    if not 0 <= fragment_index < len(fragments):
        return None
    fragment = fragments[fragment_index]
    fragment_start = int(fragment.code_offset_instructions) * 4
    fragment_end = fragment_start + len(fragment.code)
    cache_start = int(getattr(unit, "cache_start", -1))
    cache_end = int(getattr(unit, "cache_end", -1))
    if not fragment_start <= cache_start < cache_end <= fragment_end:
        return None
    return _guest_q_register_contract_for_range(
        cache=cache,
        runtime_sha256=runtime_sha256,
        fragment_index=fragment_index,
        source_effects=(
            item
            for item in getattr(unit, "normalized_effects", ())
            if item.get("side") == "arm32_source"
        ),
        cache_start=cache_start,
        cache_end=cache_end,
        require_exact_source_count=True,
    )


def _guest_q_register_contract_for_range(
    *,
    cache: MprojCache,
    runtime_sha256: str,
    fragment_index: int,
    source_effects: Iterable[Mapping[str, Any]],
    cache_start: int,
    cache_end: int,
    require_exact_source_count: bool = False,
) -> MprojRuntimeRegisterContract | None:
    """Recognize only complete SMLABB sticky-Q chains in one cache range."""

    import capstone

    fragment = cache.fragments[fragment_index]
    fragment_start = int(fragment.code_offset_instructions) * 4
    decoder = capstone.Cs(capstone.CS_ARCH_ARM64, capstone.CS_MODE_LITTLE_ENDIAN)
    decoder.detail = True
    instructions = tuple(decoder.disasm(
        fragment.code[cache_start - fragment_start:cache_end - fragment_start],
        cache_start,
    ))
    if len(instructions) * 4 != cache_end - cache_start:
        return None
    use_chain: list[dict[str, Any]] = []
    for ordinal, instruction in enumerate(instructions):
        try:
            reads, writes = instruction.regs_access()
            register_names = {
                instruction.reg_name(value) for value in (*reads, *writes)
            }
        except (AttributeError, capstone.CsError):
            return None
        if not register_names & {"w19", "x19"}:
            continue
        if ordinal == 0 or bytes(instruction.bytes) != bytes.fromhex("73769f1a"):
            return None
        producer = instructions[ordinal - 1]
        if producer.mnemonic.lower() != "adds":
            return None
        use_chain.append(
            {
                "instruction_offset": int(instruction.address),
                "instruction_bytes": bytes(instruction.bytes).hex(),
                "producer_offset": int(producer.address),
                "producer_bytes": bytes(producer.bytes).hex(),
                "operation": "sticky_set_on_signed_overflow",
            }
        )
    source_smlabb_count = sum(
        str(effect.get("mnemonic", "")).lower().startswith("smlabb")
        for effect in source_effects
    )
    if (
        not use_chain
        or not source_smlabb_count
        or (require_exact_source_count and len(use_chain) != source_smlabb_count)
    ):
        return None
    return MprojRuntimeRegisterContract.create(
        cache_sha256=cache.sha256,
        runtime_sha256=runtime_sha256,
        owner_fragment_index=fragment_index,
        register_name="x19",
        semantic_source="guest_cpsr_q_sticky",
        materialization="cpsr_q_to_boolean",
        dematerialization="boolean_to_cpsr_q",
        use_chain_digest=stable_digest(use_chain),
        instruction_offsets=(item["instruction_offset"] for item in use_chain),
    )


def build_mproj_exit_contract(
    *,
    required_exit: Mapping[str, Any],
    graph_record: Mapping[str, Any],
    dispatcher_index: MprojCache,
    metadata_index: Mapping[str, Any] | None,
    runtime_contract_registry: MprojRuntimeContractRegistry,
) -> MprojExitContract | None:
    """Resolve one exact endpoint; return None for any ambiguity."""

    del graph_record, metadata_index  # identity is supplied by exact indexes below
    cache = dispatcher_index
    target_kind = str(required_exit.get("target_kind", ""))
    edge_id = str(required_exit.get("edge_id", ""))
    target_offset = required_exit.get("target_code_offset")
    if len(edge_id) != 64:
        return None
    if target_kind == "runtime_native_return_boundary":
        registered = runtime_contract_registry.native_returns_by_edge.get(edge_id)
        if registered is not None:
            return registered
        if not _is_decoded_conditional_return_exit(required_exit):
            return None
        try:
            key = _dispatch_key_from_record(required_exit["selected_target_key"])
        except (KeyError, TypeError, ValueError):
            return None
        target = _cache_target_for_key(cache, key)
        if target is None:
            return None
        selected_offset, selected_hash = target
        return MprojExitContract.create(
            cutpoint_kind=MprojCutpointKind.NATIVE_RETURN,
            key=key,
            edge_id=edge_id,
            target_kind=target_kind,
            target_code_offset=selected_offset,
            target_code_sha256=selected_hash,
            stop_rule="at_state_bound_architectural_ras_return_target",
            source_sha256=runtime_contract_registry.source_sha256,
            cache_sha256=runtime_contract_registry.cache_sha256,
            runtime_sha256=runtime_contract_registry.runtime_sha256,
        )
    if target_kind == "declared_indirect_resolver":
        resolver = runtime_contract_registry.resolver_contracts_by_edge.get(edge_id)
        if resolver is None or len(resolver.target_keys) != 1:
            return None
        key = resolver.target_keys[0]
        target = _cache_target_for_key(cache, key)
        if target is None:
            return None
        target_offset, target_hash = target
        return MprojExitContract.create(
            cutpoint_kind=MprojCutpointKind.INDIRECT_RESOLVER,
            key=key,
            edge_id=edge_id,
            target_kind=target_kind,
            target_code_offset=target_offset,
            target_code_sha256=target_hash,
            stop_rule="before_exact_finite_cached_dispatch_target",
            source_sha256=runtime_contract_registry.source_sha256,
            cache_sha256=runtime_contract_registry.cache_sha256,
            runtime_sha256=runtime_contract_registry.runtime_sha256,
        )
    if not isinstance(target_offset, int):
        return None
    key: MprojDispatchKey | None = None
    kind: MprojCutpointKind | None = None
    target_hash = str(required_exit.get("target_code_sha256") or "")
    stop_rule = "before_exact_dispatch_target"
    if target_kind == "validated_fragment_entry":
        indices = required_exit.get("target_fragment_indices") or []
        bindings = required_exit.get("target_binding_indices") or []
        if len(indices) != 1 or len(bindings) != 1:
            return None
        index = int(indices[0])
        if not 0 <= index < len(cache.fragments):
            return None
        fragment = cache.fragments[index]
        if (
            int(bindings[0]) != fragment.bindings_index
            or target_offset != fragment.code_offset_instructions * 4
        ):
            return None
        key = MprojDispatchKey.from_guest_id(
            fragment.guest_id, fragment.bindings_index
        )
        kind = MprojCutpointKind.FRAGMENT_EXIT
        target_hash = hashlib.sha256(fragment.code).hexdigest()
    elif target_kind == "validated_future_entry":
        index = required_exit.get("target_future_index")
        bindings = required_exit.get("target_binding_indices") or []
        if not isinstance(index, int) or not 0 <= index < len(cache.futures):
            return None
        future = cache.futures[index]
        if (
            bindings != [future.bindings_index]
            or target_offset != future.code_offset_instructions * 4
        ):
            return None
        key = MprojDispatchKey.from_guest_id(future.guest_id, future.bindings_index)
        kind = MprojCutpointKind.FUTURE_ENTRY
        target_hash = hashlib.sha256(
            cache.code_image[target_offset:target_offset + 4]
        ).hexdigest()
    elif target_kind == "declared_cache_runtime_helper":
        helper = runtime_contract_registry.helper_entries_by_edge.get(edge_id)
        if helper is None or helper.target_code_offset != target_offset:
            return None
        key = helper.key
        kind = MprojCutpointKind.PRE_HELPER
        target_hash = helper.target_code_sha256
        stop_rule = helper.stop_rule
    elif target_kind == "validated_runtime_prefix_boundary":
        resolver = runtime_contract_registry.resolver_contracts_by_edge.get(edge_id)
        selected_record = required_exit.get("selected_target_key")
        try:
            selected = (
                _dispatch_key_from_record(selected_record)
                if isinstance(selected_record, Mapping)
                else resolver.target_keys[0]
                if resolver is not None and len(resolver.target_keys) == 1
                else None
            )
        except (KeyError, TypeError, ValueError):
            return None
        derived_return = _is_decoded_conditional_return_exit(required_exit)
        if (
            selected is None
            or resolver is not None and selected not in resolver.target_keys
            or resolver is None and not derived_return
        ):
            return None
        key = selected
        kind = MprojCutpointKind.RUNTIME_PREFIX
        stop_rule = (
            "state_bound_return_target_v1"
            if derived_return
            else resolver.resolver_path
            if resolver is not None
            and resolver.resolver_path == "state_bound_return_target_v1"
            else "after_decoded_edge_before_target_instruction"
        )
    elif target_kind == "metadata_internal_cfg_boundary_v1":
        selected_record = required_exit.get("selected_target_key")
        try:
            selected = (
                _dispatch_key_from_record(selected_record)
                if isinstance(selected_record, Mapping)
                else None
            )
        except (KeyError, TypeError, ValueError):
            return None
        if (
            selected is None
            or target_offset < 0
            or target_offset > len(cache.code_image)
            or target_offset % 4
        ):
            return None
        key = selected
        kind = MprojCutpointKind.UNIT_SUCCESSOR
        target_hash = hashlib.sha256(
            cache.code_image[target_offset:target_offset + 4]
        ).hexdigest()
        stop_rule = "at_exact_metadata_cfg_boundary"
    if key is None or kind is None or len(target_hash) != 64:
        return None
    return MprojExitContract.create(
        cutpoint_kind=kind,
        key=key,
        edge_id=edge_id,
        target_kind=target_kind,
        target_code_offset=target_offset,
        target_code_sha256=target_hash,
        stop_rule=stop_rule,
        source_sha256=runtime_contract_registry.source_sha256,
        cache_sha256=runtime_contract_registry.cache_sha256,
        runtime_sha256=runtime_contract_registry.runtime_sha256,
    )


def _is_decoded_conditional_return_exit(
    required_exit: Mapping[str, Any],
) -> bool:
    """Validate one synthetic endpoint at the decoded return-tail boundary."""

    if required_exit.get("derivation") != "decoded_conditional_return_tail_v1":
        return False
    edge_id = required_exit.get("edge_id")
    body = {
        key: value
        for key, value in required_exit.items()
        if key != "edge_id"
    }
    return isinstance(edge_id, str) and edge_id == stable_digest(body)


@lru_cache(maxsize=4)
def _immutable_literal_source_index(
    source_path: str,
    source_sha256: str,
) -> tuple[
    tuple[tuple[int, bytes], ...],
    tuple[tuple[int, bytes], ...],
    dict[int, dict[str, Any]],
]:
    """Parse immutable source bytes and relocations once per source identity."""

    from elftools.elf.elffile import ELFFile
    from elftools.elf.relocation import RelocationSection

    with Path(source_path).open("rb") as stream:
        elf = ELFFile(stream)
        segment_images = tuple(
            (
                int(segment["p_vaddr"]),
                bytes(segment.data())[: int(segment["p_filesz"])],
            )
            for segment in elf.iter_segments()
            if segment["p_type"] == "PT_LOAD"
        )
        section_images = tuple(
            (int(section["sh_addr"]), bytes(section.data()))
            for section in elf.iter_sections()
            if int(section["sh_flags"]) & 0x2 and int(section["sh_size"])
        )
        relocations: dict[int, dict[str, Any]] = {}
        for section in elf.iter_sections():
            if not isinstance(section, RelocationSection):
                continue
            symbols = elf.get_section(int(section["sh_link"]))
            target_index = int(section["sh_info"])
            target_section = (
                elf.get_section(target_index) if target_index else None
            )
            for relocation in section.iter_relocations():
                address = int(relocation["r_offset"])
                if elf.header["e_type"] == "ET_REL" and target_section is not None:
                    address += int(target_section["sh_addr"])
                symbol_index = int(relocation["r_info_sym"])
                symbol = (
                    symbols.get_symbol(symbol_index)
                    if symbol_index and hasattr(symbols, "get_symbol")
                    else None
                )
                type_number = int(relocation["r_info_type"])
                relocations[address] = {
                    "type": f"R_ARM_{type_number}",
                    "symbol": (
                        symbol.name if symbol is not None and symbol.name else None
                    ),
                    "symbol_value": (
                        f"0x{int(symbol['st_value']):x}"
                        if symbol is not None
                        else None
                    ),
                    "addend": (
                        int(relocation["r_addend"])
                        if relocation.is_RELA()
                        else None
                    ),
                    "section": section.name,
                }
    return segment_images, section_images, relocations


def build_immutable_literal_contracts(
    *,
    source_path: Path,
    source_sha256: str,
    effects: Iterable[Mapping[str, Any]],
) -> tuple[MprojImmutableLiteralContract, ...]:
    """Bind every immutable PC-relative load to bytes and its address use-chain."""

    from .mproj_memory_events import source_memory_events

    values = tuple(copy.deepcopy(dict(item)) for item in effects)
    segment_images, section_images, relocations = _immutable_literal_source_index(
        str(source_path.resolve()), source_sha256
    )

    def read_virtual(address: int, size: int) -> bytes:
        for start, data in segment_images:
            if start <= address and address + size <= start + len(data):
                return data[address - start : address - start + size]
        for start, data in section_images:
            if start <= address and address + size <= start + len(data):
                return data[address - start : address - start + size]
        raise MprojCacheError(
            "MPROJ_LITERAL_CONTRACT: literal bytes are not file-backed"
        )

    result: list[MprojImmutableLiteralContract] = []
    for effect_index, effect in enumerate(values):
        events = source_memory_events(effect)
        if len(events) != 1:
            continue
        event = events[0]
        address = event.get("source_address")
        if (
            event.get("access_class") != "read"
            or not isinstance(address, Mapping)
            or not isinstance(address.get("absolute"), int)
        ):
            continue
        literal_address = int(address["absolute"])
        width = int(event["access_size"])
        literal_bytes = read_virtual(literal_address, width)
        literal_value = int.from_bytes(literal_bytes, "little")
        operands = tuple(effect.get("operands") or ())
        destination = next(
            (
                str(item.get("name", "")).lower()
                for item in operands
                if isinstance(item, Mapping)
                and item.get("type") == "register"
            ),
            "",
        )
        if not destination:
            raise MprojCacheError(
                "MPROJ_LITERAL_CONTRACT: destination register is missing"
            )
        guest_pc = int(str(effect["guest_pc"]), 0)
        isa_state = str(effect["isa_state"])
        architectural_pc = (
            guest_pc + 8
            if isa_state == "arm"
            else (guest_pc + 4) & ~3
        ) & 0xFFFF_FFFF
        materialization_kind = "literal_value"
        addend = 0
        resulting_value = literal_value
        final_destination = destination
        # Recognize the canonical LDR-literal -> ADD pc address sequence.
        # Stop at the first overwrite of the literal-bearing register.
        for consumer in values[effect_index + 1:]:
            consumer_operands = tuple(consumer.get("operands") or ())
            writes = {
                str(item).lower()
                for item in consumer.get("register_writes", ())
            }
            mnemonic = str(consumer.get("mnemonic", "")).lower()
            register_names = [
                str(item.get("name", "")).lower()
                for item in consumer_operands
                if isinstance(item, Mapping)
                and item.get("type") == "register"
            ]
            if (
                mnemonic.startswith("add")
                and len(register_names) >= 3
                and destination in register_names[1:]
                and "pc" in register_names[1:]
            ):
                final_destination = register_names[0]
                consumer_pc = int(str(consumer["guest_pc"]), 0)
                consumer_state = str(consumer["isa_state"])
                pc_value = (
                    consumer_pc + 8
                    if consumer_state == "arm"
                    else (consumer_pc + 4) & ~3
                ) & 0xFFFF_FFFF
                immediate = sum(
                    int(item.get("value", 0))
                    for item in consumer_operands
                    if isinstance(item, Mapping)
                    and item.get("type") == "immediate"
                )
                addend = pc_value + immediate
                resulting_value = (literal_value + addend) & 0xFFFF_FFFF
                materialization_kind = "pc_relative_address"
                break
            if destination in writes:
                break
        relocation = relocations.get(
            literal_address,
            {
                "type": "none",
                "symbol": None,
                "symbol_value": None,
                "addend": None,
                "section": None,
            },
        )
        result.append(
            MprojImmutableLiteralContract.create(
                source_sha256=source_sha256,
                source_effect_id=str(effect["effect_id"]),
                guest_pc=guest_pc,
                isa_state=isa_state,
                architectural_pc=architectural_pc,
                literal_address=literal_address,
                literal_bytes=literal_bytes,
                relocation_interpretation=relocation,
                destination_register=final_destination,
                materialization_kind=materialization_kind,
                addend=addend,
                resulting_guest_value=resulting_value,
            )
        )
    return tuple(result)


def _dispatch_key_from_record(record: Mapping[str, Any]) -> MprojDispatchKey:
    guest_value = record["guest_pc"]
    return MprojDispatchKey(
        guest_pc=(int(guest_value, 0) if isinstance(guest_value, str) else int(guest_value)),
        isa_state=MprojIsaState(str(record["isa_state"])),
        bindings_index=int(record["bindings_index"]),
    )

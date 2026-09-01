"""Typed, ordered memory events used by Mproj unit construction and replay."""

from __future__ import annotations

import copy
from collections import defaultdict
from collections.abc import Mapping
from dataclasses import dataclass
from typing import Any

from .io import stable_digest
from .mproj_bridge import MprojCacheError


MPROJ_MEMORY_EVENT_SCHEMA_VERSION = 1
MPROJ_MEMORY_EVENT_CONTRACT_VERSION = (
    "typed-ordered-memory-v4-proven-neon-fault-chunks"
)


@dataclass(frozen=True, slots=True)
class MprojMemoryEvent:
    semantic_kind: str
    access_class: str
    address_equation: dict[str, Any]
    width: int
    event_ordinal: int
    writeback: bool
    memory_ordering: str
    exclusive_monitor_identity: str | None
    status_result_register: str | None
    faultable: bool
    restart_metadata_identity: str | None
    event_id: str

    @classmethod
    def create(
        cls,
        *,
        semantic_kind: str,
        access_class: str,
        address_equation: Mapping[str, Any],
        width: int,
        event_ordinal: int,
        writeback: bool = False,
        memory_ordering: str = "relaxed",
        exclusive_monitor_identity: str | None = None,
        status_result_register: str | None = None,
        faultable: bool = True,
        restart_metadata_identity: str | None = None,
    ) -> "MprojMemoryEvent":
        if semantic_kind not in {
            "ordinary",
            "exclusive-read",
            "exclusive-write",
            "atomic-rmw",
        }:
            raise MprojCacheError("MPROJ_MEMORY_EVENT: invalid semantic kind")
        if access_class not in {"read", "write", "read_write"}:
            raise MprojCacheError("MPROJ_MEMORY_EVENT: invalid access class")
        if width <= 0 or event_ordinal < 0:
            raise MprojCacheError("MPROJ_MEMORY_EVENT: invalid width or ordinal")
        address = copy.deepcopy(dict(address_equation))
        body = {
            "schema_version": MPROJ_MEMORY_EVENT_SCHEMA_VERSION,
            "contract_version": MPROJ_MEMORY_EVENT_CONTRACT_VERSION,
            "semantic_kind": semantic_kind,
            "access_class": access_class,
            "address_equation": address,
            "width": width,
            "event_ordinal": event_ordinal,
            "writeback": bool(writeback),
            "memory_ordering": memory_ordering,
            "exclusive_monitor_identity": exclusive_monitor_identity,
            "status_result_register": status_result_register,
            "faultable": bool(faultable),
            "restart_metadata_identity": restart_metadata_identity,
        }
        return cls(
            semantic_kind=semantic_kind,
            access_class=access_class,
            address_equation=address,
            width=width,
            event_ordinal=event_ordinal,
            writeback=bool(writeback),
            memory_ordering=memory_ordering,
            exclusive_monitor_identity=exclusive_monitor_identity,
            status_result_register=status_result_register,
            faultable=bool(faultable),
            restart_metadata_identity=restart_metadata_identity,
            event_id=stable_digest(body),
        )

    def as_record(self) -> dict[str, Any]:
        body = {
            "schema_version": MPROJ_MEMORY_EVENT_SCHEMA_VERSION,
            "contract_version": MPROJ_MEMORY_EVENT_CONTRACT_VERSION,
            "semantic_kind": self.semantic_kind,
            "access_class": self.access_class,
            "address_equation": copy.deepcopy(self.address_equation),
            "width": self.width,
            "event_ordinal": self.event_ordinal,
            "writeback": self.writeback,
            "memory_ordering": self.memory_ordering,
            "exclusive_monitor_identity": self.exclusive_monitor_identity,
            "status_result_register": self.status_result_register,
            "faultable": self.faultable,
            "restart_metadata_identity": self.restart_metadata_identity,
        }
        return {**body, "event_id": self.event_id}


@dataclass(frozen=True, slots=True)
class MprojMemoryEventSequence:
    events: tuple[MprojMemoryEvent, ...]
    sequence_id: str

    @classmethod
    def create(cls, events: tuple[MprojMemoryEvent, ...]) -> "MprojMemoryEventSequence":
        if tuple(item.event_ordinal for item in events) != tuple(range(len(events))):
            raise MprojCacheError("MPROJ_MEMORY_SEQUENCE: ordinals are not contiguous")
        return cls(events=events, sequence_id=stable_digest([item.event_id for item in events]))


@dataclass(frozen=True, slots=True)
class MprojMemoryPairingProof:
    source_sequence_id: str
    cache_sequence_id: str
    event_pairs: tuple[tuple[str, str], ...]
    proof_id: str

    @classmethod
    def create(
        cls,
        *,
        source: MprojMemoryEventSequence,
        cache: MprojMemoryEventSequence,
        event_pairs: tuple[tuple[str, str], ...],
    ) -> "MprojMemoryPairingProof":
        body = {
            "contract_version": MPROJ_MEMORY_EVENT_CONTRACT_VERSION,
            "source_sequence_id": source.sequence_id,
            "cache_sequence_id": cache.sequence_id,
            "event_pairs": [list(item) for item in event_pairs],
        }
        return cls(
            source_sequence_id=source.sequence_id,
            cache_sequence_id=cache.sequence_id,
            event_pairs=event_pairs,
            proof_id=stable_digest(body),
        )


def analyze_ordered_memory_access_contracts(
    *,
    cache_code: bytes,
    cache_start: int,
    source_effects: tuple[Mapping[str, Any], ...],
    metadata_events: tuple[Any, ...] | None = None,
    allow_atomic: bool = False,
    private_cache_bases: frozenset[str] = frozenset({"sp"}),
    included_cache_instruction_offsets: frozenset[int] | None = None,
) -> tuple[tuple[dict[str, Any], ...], str | None]:
    """Return exact ordinary contracts and classify typed atomic frontiers."""

    import capstone

    source_events: list[dict[str, Any]] = []
    for effect in source_effects:
        values = source_memory_events(effect)
        if not values:
            return (), "source_event_shape_unsupported"
        source_events.extend(values)
    if not allow_atomic and any(
        item.get("semantic_kind", "ordinary") != "ordinary"
        for item in source_events
    ):
        return (), "source_atomic_or_exclusive"
    if allow_atomic and not _exclusive_sequence_is_complete(source_events):
        return (), "source_exclusive_sequence_incomplete"
    decoder = capstone.Cs(capstone.CS_ARCH_ARM64, capstone.CS_MODE_LITTLE_ENDIAN)
    decoder.detail = True
    decoder.skipdata = False
    cache_events: list[dict[str, Any]] = []
    private_cache_events = 0
    for instruction in decoder.disasm(cache_code, cache_start):
        if (
            included_cache_instruction_offsets is not None
            and int(instruction.address) not in included_cache_instruction_offsets
        ):
            continue
        memory_operands = tuple(
            operand
            for operand in instruction.operands
            if operand.type == capstone.CS_OP_MEM
        )
        if not memory_operands:
            continue
        memory_bases = {
            instruction.reg_name(operand.mem.base).lower()
            for operand in memory_operands
            if operand.mem.base
        }
        if memory_bases and memory_bases <= private_cache_bases:
            private_cache_events += 1
            continue
        values = cache_memory_events(instruction)
        if not values:
            if _atomic_cache_mnemonic(instruction.mnemonic.lower()):
                return (), "cache_atomic_or_exclusive"
            if any(
                instruction.reg_name(operand.reg).lower().startswith(("b", "h", "s", "d", "q", "v"))
                for operand in instruction.operands
                if operand.type == capstone.CS_OP_REG
            ):
                return (), "cache_vector_or_fp"
            return (), "cache_event_shape_unsupported"
        if not allow_atomic and any(
            item.get("semantic_kind", "ordinary") != "ordinary"
            for item in values
        ):
            return (), "cache_atomic_or_exclusive"
        for value in values:
            if value.get("cache_base") in private_cache_bases:
                private_cache_events += 1
            else:
                cache_events.append(value)
    if not source_events and not cache_events and private_cache_events:
        return (), "cache_private_memory_only"
    if not source_events and cache_events:
        return (), "cache_memory_without_source_event"
    if source_events and not cache_events:
        return (), "source_memory_without_cache_event"
    if allow_atomic and not _exclusive_sequence_is_complete(cache_events):
        return (), "cache_exclusive_sequence_incomplete"
    if source_events and cache_events and metadata_events is not None:
        return pair_memory_events_by_fault_metadata(
            source_events=source_events,
            cache_events=cache_events,
            metadata_events=metadata_events,
        )
    paired = _pair_or_coalesce_memory_events(source_events, cache_events)
    if paired is None:
        return (), "event_count_mismatch"
    return tuple(_merged_contract(source, cached) for source, cached in paired), None


def pair_memory_events_by_fault_metadata(
    *,
    source_events: list[dict[str, Any]],
    cache_events: list[dict[str, Any]],
    metadata_events: tuple[Any, ...],
) -> tuple[tuple[dict[str, Any], ...], str | None]:
    guest_pcs_by_offset: defaultdict[int, set[int]] = defaultdict(set)
    for event in metadata_events:
        if event.kind == "fault_point":
            guest_pcs_by_offset[int(event.cache_instruction_offset)].add(
                int(event.guest_pc) & ~1
            )
    source_by_pc: defaultdict[int, list[dict[str, Any]]] = defaultdict(list)
    source_order: list[int] = []
    for event in source_events:
        pc = event.get("source_guest_pc")
        if not isinstance(pc, int):
            return (), "source_event_pc_missing"
        if pc not in source_by_pc:
            source_order.append(pc)
        source_by_pc[pc].append(event)
    cache_by_pc: defaultdict[int, list[dict[str, Any]]] = defaultdict(list)
    for event in cache_events:
        pcs = guest_pcs_by_offset.get(int(event["cache_instruction_offset"]), set())
        if len(pcs) != 1:
            return (), "cache_event_fault_metadata_ambiguous"
        cache_by_pc[next(iter(pcs))].append(event)
    for pc in set(source_by_pc) - set(cache_by_pc):
        if all(_source_event_is_immutable_literal(item) for item in source_by_pc[pc]):
            del source_by_pc[pc]
    if set(source_by_pc) != set(cache_by_pc):
        return (), "event_guest_pc_set_mismatch"
    result: list[dict[str, Any]] = []
    for pc in source_order:
        if pc not in source_by_pc:
            continue
        paired = _pair_or_coalesce_memory_events(source_by_pc[pc], cache_by_pc[pc])
        if paired is None:
            return (), "event_count_mismatch"
        result.extend(_merged_contract(source, cached) for source, cached in paired)
    return tuple(result), None


def source_memory_events(effect: Mapping[str, Any]) -> tuple[dict[str, Any], ...]:
    encoded = str(effect.get("mnemonic", "")).lower()
    mnemonic = _normalized_arm_memory_mnemonic(encoded)
    condition = arm_condition_from_mnemonic(encoded, mnemonic)
    operands = tuple(effect.get("operands", ()))
    memories = tuple(
        item
        for item in operands
        if isinstance(item, Mapping) and item.get("type") == "memory"
    )
    memory = memories[0] if len(memories) == 1 else None
    exclusive_read = mnemonic.startswith(("ldrex", "ldaex"))
    exclusive_write = mnemonic.startswith(("strex", "stlex"))
    atomic_rmw = mnemonic.startswith("swp")
    access_class = (
        "read" if exclusive_read or mnemonic.startswith(("ldr", "ldm", "vldr", "vld1.")) or mnemonic == "pop"
        else "write" if exclusive_write or mnemonic.startswith(("str", "stm", "vstr", "vst1.")) or mnemonic == "push"
        else "read_write" if atomic_rmw
        else None
    )
    if access_class is None:
        return ()
    scalar_size = (
        1 if mnemonic.endswith("b") and mnemonic.startswith(("ldr", "str", "ldrex", "strex", "ldaex", "stlex", "swp"))
        else 2 if mnemonic.endswith("h") and mnemonic.startswith(("ldr", "str", "ldrex", "strex", "ldaex", "stlex"))
        else 8 if mnemonic.endswith("d") and mnemonic.startswith(("ldrex", "strex", "ldaex", "stlex"))
        else 4
    )
    registers = [
        item for item in operands
        if isinstance(item, Mapping) and item.get("type") == "register"
    ]
    if exclusive_read or exclusive_write or atomic_rmw:
        if memory is None:
            return ()
        address = _source_scalar_address(
            effect=effect,
            base=str(memory.get("base") or "").lower(),
            index=(str(memory["index"]).lower() if memory.get("index") is not None else None),
            memory=memory,
        )
        if address is None:
            return ()
        addresses, sizes = [address], [scalar_size]
    elif mnemonic.startswith(("vldr", "vstr", "vld1.", "vst1.")):
        if memory is None or not registers or memory.get("index") is not None:
            return ()
        names = [str(item.get("name", "")).lower() for item in registers]
        if mnemonic.startswith(("vldr", "vstr")):
            if len(names) != 1 or not names[0].startswith(("s", "d")):
                return ()
            sizes = [4 if names[0].startswith("s") else 8]
        else:
            d_registers = _source_neon_structure_d_registers(names)
            if d_registers is None:
                return ()
            sizes = [8] * len(d_registers)
        address = _source_scalar_address(
            effect=effect,
            base=str(memory.get("base") or "").lower(),
            index=None,
            memory=memory,
        )
        if address is None:
            return ()
        addresses = [
            (
                {"absolute": int(address["absolute"]) + 8 * ordinal}
                if "absolute" in address
                else {
                    **address,
                    "displacement": int(address.get("displacement", 0))
                    + 8 * ordinal,
                }
            )
            for ordinal in range(len(sizes))
        ]
    elif mnemonic.startswith(("ldm", "stm")) or mnemonic in {"push", "pop"}:
        if mnemonic in {"push", "pop"}:
            base, transferred = "sp", registers
        else:
            if len(registers) < 2:
                return ()
            base = str(registers[0].get("name", "")).lower()
            transferred = registers[1:]
        if base not in {"sp", "r13"} and _guest_gpr_index(base) is None:
            return ()
        mode = "db" if mnemonic == "push" else "ia" if mnemonic in {"pop", "ldm", "stm"} else mnemonic[3:]
        if mode not in {"ia", "ib", "da", "db"} or not transferred:
            return ()
        displacement = {"ia": 0, "ib": 4, "da": -4 * (len(transferred) - 1), "db": -4 * len(transferred)}[mode]
        addresses = [
            {"base": base, "index": None, "displacement": displacement + 4 * ordinal, "scale": 1, "shift_type": 0, "shift_value": 0}
            for ordinal in range(len(transferred))
        ]
        sizes = [4] * len(addresses)
    else:
        if memory is None:
            return ()
        address = _source_scalar_address(
            effect=effect,
            base=str(memory.get("base") or "").lower(),
            index=(str(memory["index"]).lower() if memory.get("index") is not None else None),
            memory=memory,
        )
        if address is None:
            return ()
        count = 2 if mnemonic in {"ldrd", "strd"} else 1
        addresses = [
            ({"absolute": int(address["absolute"]) + scalar_size * ordinal} if "absolute" in address else {**address, "displacement": int(address.get("displacement", 0)) + scalar_size * ordinal})
            for ordinal in range(count)
        ]
        sizes = [scalar_size] * len(addresses)
    semantic_kind = (
        "exclusive-read"
        if exclusive_read
        else "exclusive-write"
        if exclusive_write
        else "atomic-rmw"
        if atomic_rmw
        else "ordinary"
    )
    status_register = (
        str(registers[0].get("name", "")).lower()
        if (exclusive_write or atomic_rmw) and registers
        else None
    )
    ordering = (
        "acquire"
        if mnemonic.startswith("ldaex")
        else "release"
        if mnemonic.startswith("stlex")
        else "exclusive"
        if exclusive_read or exclusive_write
        else "relaxed"
    )
    return tuple(
        {
            "access_class": access_class,
            "access_size": size,
            "source_mnemonic": encoded,
            "source_address": address,
            "source_writeback": bool(effect.get("writeback")),
            "source_effect_id": str(effect["effect_id"]),
            "source_guest_pc": int(str(effect["guest_pc"]), 0) if effect.get("guest_pc") is not None else None,
            "source_event_subordinal": ordinal,
            "semantic_kind": semantic_kind,
            "memory_ordering": ordering,
            "exclusive_monitor_identity": "guest-exclusive-monitor" if exclusive_read or exclusive_write else None,
            "status_result_register": status_register,
            "source_condition": condition,
            "fault_granularity": (
                "ordered-d-register-8-byte-v1"
                if mnemonic.startswith(("vld1.", "vst1."))
                else None
            ),
            "predicate_outcomes": (
                predicated_memory_outcomes(
                    effect_id=str(effect["effect_id"]),
                    condition=condition,
                )
                if condition != "al"
                else ()
            ),
        }
        for ordinal, (address, size) in enumerate(zip(addresses, sizes, strict=True))
    )


def _source_neon_structure_d_registers(
    names: list[str],
) -> tuple[int, ...] | None:
    """Return one or two contiguous D-register lanes for a VLD1/VST1 list."""

    lanes: list[int] = []
    for name in names:
        if len(name) < 2 or not name[1:].isdigit():
            return None
        index = int(name[1:])
        if name.startswith("d") and 0 <= index < 32:
            lanes.append(index)
        elif name.startswith("q") and 0 <= index < 16:
            lanes.extend((index * 2, index * 2 + 1))
        else:
            return None
    if len(lanes) not in {1, 2}:
        return None
    first = lanes[0]
    return tuple(lanes) if lanes == list(range(first, first + len(lanes))) else None


def cache_memory_events(instruction: Any) -> tuple[dict[str, Any], ...]:
    import capstone

    mnemonic = instruction.mnemonic.lower()
    memory = [item for item in instruction.operands if item.type == capstone.CS_OP_MEM]
    registers = [item for item in instruction.operands if item.type == capstone.CS_OP_REG]
    if len(memory) != 1 or not registers:
        return ()
    semantic_kind = "ordinary"
    access_class = "read" if mnemonic.startswith("ld") else "write" if mnemonic.startswith("st") else None
    status_register = None
    ordering = "relaxed"
    if mnemonic.startswith(("ldxr", "ldaxr", "ldxp", "ldaxp")):
        semantic_kind, access_class = "exclusive-read", "read"
        ordering = "acquire" if mnemonic.startswith(("ldax",)) else "exclusive"
    elif mnemonic.startswith(("stxr", "stlxr", "stxp", "stlxp")):
        semantic_kind, access_class = "exclusive-write", "write"
        status_register = instruction.reg_name(registers[0].reg).lower()
        registers = registers[1:]
        ordering = "release" if mnemonic.startswith("stlx") else "exclusive"
    elif mnemonic.startswith(("cas", "swp")):
        semantic_kind, access_class = "atomic-rmw", "read_write"
        ordering = _a64_atomic_memory_ordering(mnemonic)
    if access_class is None or not registers:
        return ()
    vector_structure = mnemonic in {"ld1", "st1"}
    pair = mnemonic.startswith(("ldp", "stp", "ldnp", "stnp", "ldxp", "ldaxp", "stxp", "stlxp"))
    atomic_registers = list(registers)
    transferred = registers if vector_structure else registers[:2] if pair else registers[:1]
    if pair and len(transferred) != 2:
        return ()
    names = [instruction.reg_name(item.reg).lower() for item in transferred]
    if semantic_kind == "atomic-rmw":
        if len(atomic_registers) < 2:
            return ()
        result_index = 0 if mnemonic.startswith("cas") else 1
        status_register = instruction.reg_name(
            atomic_registers[result_index].reg
        ).lower()
    base = instruction.reg_name(memory[0].mem.base).lower() if memory[0].mem.base else "none"
    index = instruction.reg_name(memory[0].mem.index).lower() if memory[0].mem.index else None
    if vector_structure:
        import re
        arrangements = re.findall(r"v\d+\.(\d+)([bhsd])", instruction.op_str.lower())
        widths = {"b": 1, "h": 2, "s": 4, "d": 8}
        if len(arrangements) != len(names):
            return ()
        register_sizes = tuple(
            int(lane_count) * widths[kind]
            for lane_count, kind in arrangements
        )
        if any(size not in {8, 16} for size in register_sizes):
            return ()
        total_size = sum(register_sizes)
        if total_size not in {8, 16}:
            return ()
        sizes = [8] * (total_size // 8)
    elif any(not name.startswith(("w", "x", "s", "d", "q")) for name in names):
        return ()
    elif mnemonic.startswith(("ldrb", "ldurb", "ldrsb", "ldursb", "strb", "sturb")) or mnemonic.endswith("b") and semantic_kind != "ordinary":
        sizes = [1] * len(names)
    elif mnemonic.startswith(("ldrh", "ldurh", "ldrsh", "ldursh", "strh", "sturh")) or mnemonic.endswith("h") and semantic_kind != "ordinary":
        sizes = [2] * len(names)
    elif mnemonic.startswith(("ldrsw", "ldursw")):
        sizes = [4] * len(names)
    else:
        sizes = [8 if name.startswith(("x", "d")) else 16 if name.startswith("q") else 4 for name in names]
    return tuple(
        {
            "cache_instruction_offset": int(instruction.address),
            "cache_mnemonic": mnemonic,
            "cache_writeback": bool(getattr(instruction, "writeback", False)),
            "cache_base": base,
            "cache_index": index,
            "cache_displacement": int(memory[0].mem.disp),
            "cache_event_subordinal": ordinal,
            "access_class": access_class,
            "access_size": size,
            "semantic_kind": semantic_kind,
            "memory_ordering": ordering,
            "exclusive_monitor_identity": "guest-exclusive-monitor" if semantic_kind.startswith("exclusive") else None,
            "status_result_register": status_register,
            "fault_granularity": (
                "ordered-d-register-8-byte-v1" if vector_structure else None
            ),
        }
        for ordinal, size in enumerate(sizes)
    )


def _pair_or_coalesce_memory_events(
    sources: list[dict[str, Any]], cached: list[dict[str, Any]]
) -> list[tuple[dict[str, Any], dict[str, Any]]] | None:
    reordered = _pair_memory_events_by_relative_address(sources, cached)
    if reordered is not None:
        return reordered
    result: list[tuple[dict[str, Any], dict[str, Any]]] = []
    source_index = 0
    for cache_event in cached:
        cache_size = int(cache_event["access_size"])
        group: list[dict[str, Any]] = []
        group_size = 0
        while source_index < len(sources) and group_size < cache_size:
            source = sources[source_index]
            if source.get("access_class") != cache_event.get("access_class"):
                return None
            if source.get("semantic_kind", "ordinary") != cache_event.get("semantic_kind", "ordinary"):
                return None
            if source.get("memory_ordering", "relaxed") != cache_event.get("memory_ordering", "relaxed"):
                return None
            if source.get("exclusive_monitor_identity") != cache_event.get("exclusive_monitor_identity"):
                return None
            if source.get("fault_granularity") != cache_event.get(
                "fault_granularity"
            ):
                return None
            source_result = source.get("status_result_register")
            cache_result = cache_event.get("status_result_register")
            if (source_result is None) != (cache_result is None):
                return None
            group.append(source)
            group_size += int(source["access_size"])
            source_index += 1
        if group_size != cache_size or not _source_events_are_contiguous(group):
            return None
        result.append(({**group[0], "access_size": cache_size, "source_event_count": len(group)}, cache_event))
    return result if source_index == len(sources) else None


def _pair_memory_events_by_relative_address(
    sources: list[dict[str, Any]], cached: list[dict[str, Any]]
) -> list[tuple[dict[str, Any], dict[str, Any]]] | None:
    """Pair equal-width accesses when cache execution order differs.

    ARM block transfers may be lowered to multiple A64 pair instructions in an
    order that is different from the source transfer's architectural address
    order.  A unique relative-address match is sufficient to recover the
    pairing, but indexed, absolute, coalesced, and ambiguous shapes must remain
    on the ordinary ordered path.
    """

    if not sources or len(sources) != len(cached):
        return None
    source_by_key: dict[tuple[Any, ...], dict[str, Any]] = {}
    cache_by_key: dict[tuple[Any, ...], dict[str, Any]] = {}
    for source in sources:
        key = _relative_memory_event_key(source, source_side=True)
        if key is None or key in source_by_key:
            return None
        source_by_key[key] = source
    for cache in cached:
        key = _relative_memory_event_key(cache, source_side=False)
        if key is None or key in cache_by_key:
            return None
        cache_by_key[key] = cache
    if set(source_by_key) != set(cache_by_key):
        return None
    return [
        ({**source_by_key[key], "source_event_count": 1}, cache)
        for cache in cached
        for key in (_relative_memory_event_key(cache, source_side=False),)
        if key is not None
    ]


def _relative_memory_event_key(
    event: Mapping[str, Any], *, source_side: bool
) -> tuple[Any, ...] | None:
    """Return a conservative effective-address key for one scalar event."""

    if source_side:
        address = event.get("source_address")
        if not isinstance(address, Mapping) or "absolute" in address:
            return None
        base = _memory_register_identity(address.get("base"))
        index = address.get("index")
        if base is None or index is not None:
            return None
        if (
            int(address.get("scale", 1)) != 1
            or int(address.get("shift_type", 0)) != 0
            or int(address.get("shift_value", 0)) != 0
        ):
            return None
        displacement = int(address.get("displacement", 0))
    else:
        base = _memory_register_identity(event.get("cache_base"))
        if base is None or event.get("cache_index") is not None:
            return None
        width = int(event.get("access_size", 0))
        if width <= 0:
            return None
        displacement = int(event.get("cache_displacement", 0)) + (
            int(event.get("cache_event_subordinal", 0)) * width
        )
    status_result = event.get(
        "status_result_register" if source_side else "status_result_register"
    )
    return (
        base,
        displacement,
        int(event.get("access_size", 0)),
        event.get("access_class"),
        event.get("semantic_kind", "ordinary"),
        event.get("memory_ordering", "relaxed"),
        event.get("exclusive_monitor_identity"),
        status_result is not None,
        event.get("fault_granularity"),
    )


def _memory_register_identity(value: Any) -> int | None:
    """Normalize ARM32/A64 GPR spellings used by relative memory events."""

    if value is None:
        return None
    name = str(value).lower()
    aliases = {"sp": 13, "r13": 13, "x13": 13, "w13": 13}
    if name in aliases:
        return aliases[name]
    if len(name) > 1 and name[0] in {"r", "x", "w"} and name[1:].isdigit():
        register = int(name[1:])
        return register if 0 <= register <= 12 else None
    return {"sb": 9, "sl": 10, "fp": 11, "ip": 12}.get(name)


def _source_events_are_contiguous(events: list[dict[str, Any]]) -> bool:
    if not events:
        return False
    first = events[0]
    address0 = first.get("source_address")
    if not isinstance(address0, Mapping):
        return False
    offset = 0
    for ordinal, event in enumerate(events):
        address = event.get("source_address")
        if (
            event.get("source_effect_id") != first.get("source_effect_id")
            or int(event.get("source_event_subordinal", -1)) != int(first.get("source_event_subordinal", -1)) + ordinal
            or bool(event.get("source_writeback")) != bool(first.get("source_writeback"))
            or not isinstance(address, Mapping)
        ):
            return False
        if "absolute" in address0:
            if set(address) != {"absolute"} or address.get("absolute") != int(address0["absolute"]) + offset:
                return False
        elif any(address.get(key) != address0.get(key) for key in {"base", "index", "scale", "shift_type", "shift_value"}) or int(address.get("displacement", 0)) != int(address0.get("displacement", 0)) + offset:
            return False
        offset += int(event["access_size"])
    return True


def _merged_contract(source: dict[str, Any], cached: dict[str, Any]) -> dict[str, Any]:
    return {
        **source,
        "source_status_result_register": source.get("status_result_register"),
        **{key: value for key, value in cached.items() if key != "cache_base"},
        "cache_status_result_register": cached.get("status_result_register"),
    }


def arm_condition_from_mnemonic(encoded: str, normalized: str | None = None) -> str:
    """Return the canonical ARM condition suffix for one decoded mnemonic."""

    mnemonic = encoded.lower()
    base = _normalized_arm_memory_mnemonic(mnemonic) if normalized is None else normalized
    suffix = mnemonic[len(base):] if mnemonic.startswith(base) else ""
    aliases = {"hs": "cs", "lo": "cc"}
    conditions = {
        "eq", "ne", "cs", "hs", "cc", "lo", "mi", "pl", "vs", "vc",
        "hi", "ls", "ge", "lt", "gt", "le", "al",
    }
    if suffix not in conditions:
        return "al"
    return aliases.get(suffix, suffix)


def arm_condition_holds(condition: str, nzcv: int) -> bool:
    """Evaluate an ARM condition against a four-bit NZCV value."""

    condition = {"hs": "cs", "lo": "cc"}.get(condition.lower(), condition.lower())
    if not 0 <= nzcv <= 0xF:
        raise MprojCacheError("MPROJ_MEMORY_PREDICATE: NZCV is outside four bits")
    n, z, c, v = ((nzcv >> shift) & 1 for shift in (3, 2, 1, 0))
    predicates = {
        "eq": z == 1,
        "ne": z == 0,
        "cs": c == 1,
        "cc": c == 0,
        "mi": n == 1,
        "pl": n == 0,
        "vs": v == 1,
        "vc": v == 0,
        "hi": c == 1 and z == 0,
        "ls": c == 0 or z == 1,
        "ge": n == v,
        "lt": n != v,
        "gt": z == 0 and n == v,
        "le": z == 1 or n != v,
        "al": True,
    }
    if condition not in predicates:
        raise MprojCacheError("MPROJ_MEMORY_PREDICATE: unsupported ARM condition")
    return predicates[condition]


def predicated_memory_outcomes(
    *, effect_id: str, condition: str
) -> tuple[dict[str, Any], dict[str, Any]]:
    """Name taken and suppressed architectural outcomes independently."""

    if len(effect_id) != 64 or condition == "al":
        raise MprojCacheError("MPROJ_MEMORY_PREDICATE: invalid predicate identity")
    result = []
    for outcome in ("taken", "not_taken"):
        body = {
            "contract_version": MPROJ_MEMORY_EVENT_CONTRACT_VERSION,
            "kind": "predicated_memory",
            "source_effect_id": effect_id,
            "condition": condition,
            "outcome": outcome,
            "effects": (
                "paired_ordered_memory_event"
                if outcome == "taken"
                else "no_access_fault_writeback_or_destination_change"
            ),
        }
        result.append({**body, "outcome_id": stable_digest(body)})
    return result[0], result[1]


def _source_event_is_immutable_literal(event: Mapping[str, Any]) -> bool:
    address = event.get("source_address")
    return event.get("access_class") == "read" and isinstance(address, Mapping) and isinstance(address.get("absolute"), int)


def _exclusive_sequence_is_complete(events: list[dict[str, Any]]) -> bool:
    """Reject a store-exclusive that has no in-unit monitor-producing read."""

    monitor_live = False
    for event in events:
        kind = event.get("semantic_kind", "ordinary")
        if kind == "exclusive-read":
            monitor_live = True
        elif kind == "exclusive-write":
            if not monitor_live:
                return False
            monitor_live = False
        elif monitor_live and event.get("access_class") in {"write", "read_write"}:
            monitor_live = False
    return True


def _atomic_cache_mnemonic(mnemonic: str) -> bool:
    return mnemonic.startswith(("ldxr", "ldaxr", "ldxp", "ldaxp", "stxr", "stlxr", "stxp", "stlxp", "cas", "swp"))


def _a64_atomic_memory_ordering(mnemonic: str) -> str:
    """Decode CAS/SWP ordering suffixes without mistaking CAS's name for acquire."""

    suffix = mnemonic[3:]
    if suffix.endswith(("b", "h")):
        suffix = suffix[:-1]
    if suffix == "al":
        return "acq_rel"
    if suffix == "a":
        return "acquire"
    if suffix == "l":
        return "release"
    return "relaxed"


def _normalized_arm_memory_mnemonic(mnemonic: str) -> str:
    conditions = {"eq", "ne", "cs", "hs", "cc", "lo", "mi", "pl", "vs", "vc", "hi", "ls", "ge", "lt", "gt", "le", "al"}
    bases = (
        "ldrexb", "ldrexh", "ldrexd", "ldrex", "strexb", "strexh", "strexd", "strex",
        "ldaexb", "ldaexh", "ldaexd", "ldaex", "stlexb", "stlexh", "stlexd", "stlex",
        "swpb", "swp",
        "ldrsb", "ldrsh", "ldrb", "ldrh", "ldrd", "ldr", "strb", "strh", "strd", "str",
        "ldmia", "ldmib", "ldmda", "ldmdb", "ldm", "stmia", "stmib", "stmda", "stmdb", "stm",
        "vldr", "vstr", "vld1.8", "vld1.16", "vld1.32", "vld1.64", "vst1.8", "vst1.16", "vst1.32", "vst1.64", "push", "pop",
    )
    for base in bases:
        if mnemonic == base or mnemonic.startswith(base) and mnemonic[len(base):] in conditions:
            return base
    return mnemonic


def _source_scalar_address(
    *, effect: Mapping[str, Any], base: str, index: str | None, memory: Mapping[str, Any]
) -> dict[str, Any] | None:
    displacement = int(memory.get("displacement", 0))
    shift_value = int(memory.get("shift_value", 0))
    shift_type = int(memory.get("shift_type", 0))
    if index is not None and shift_value and shift_type != 2:
        return None
    if base == "pc":
        if index is not None or effect.get("guest_pc") is None or effect.get("isa_state") not in {"arm", "thumb"}:
            return None
        pc = int(str(effect["guest_pc"]), 0)
        architectural_pc = pc + 8 if effect["isa_state"] == "arm" else (pc + 4) & ~3
        return {"absolute": (architectural_pc + displacement) & 0xFFFF_FFFF}
    if (base not in {"sp", "r13"} and _guest_gpr_index(base) is None) or (index is not None and _guest_gpr_index(index) is None) or index == base:
        return None
    return {"base": base, "index": index, "displacement": displacement, "scale": int(memory.get("scale", 1)), "shift_type": shift_type, "shift_value": shift_value}


def _guest_gpr_index(name: str) -> int | None:
    normalized = {"sb": "r9", "sl": "r10", "fp": "r11", "ip": "r12"}.get(name.lower(), name.lower())
    if normalized.startswith("r") and normalized[1:].isdigit():
        index = int(normalized[1:])
        return index if 0 <= index <= 12 else None
    return None


# Builder compatibility aliases; the public names above avoid leaking its
# historical private naming into the reusable contract module.
_analyze_ordered_memory_access_contracts = analyze_ordered_memory_access_contracts
_source_memory_events = source_memory_events
_cache_memory_events = cache_memory_events
_pair_memory_events_by_fault_metadata = pair_memory_events_by_fault_metadata

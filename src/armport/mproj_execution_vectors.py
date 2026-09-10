"""Vector provenance, matching, and materialization for Mproj execution."""

from __future__ import annotations

import re
import struct
from collections.abc import Mapping
from dataclasses import dataclass
from functools import lru_cache
from typing import Any

from .mproj_bindings import MprojDecodedBindingProfile, decode_mproj_binding_profile
from .mproj_bridge import MprojCache, MprojCacheError
from .mproj_cfg import (
    _arm_branch_condition,
    _predicated_effect_condition,
    _predicated_effect_outcome,
)
from .mproj_entry_contracts import (
    entry_register_materializations_match,
    entry_state_materializations_match,
)
from .mproj_flag_ownership import source_fp_immediate_transfer_ordinals
from .mproj_fp_semantics import (
    is_exact_vmrs_nzcv_transfer,
    normalize_mproj_fp_mnemonic,
    validate_mproj_fp_source_shapes,
)
from .mproj_runtime_contracts import MprojImmutableLiteralContract
from .mproj_execution_flags import _arm_gpr_index

# Kept local to avoid coupling the vector leaf back to the runner facade.
GUEST_REGION_SIZE = 0x1_0000


def _validate_fp_transfer_cache_shape(
    unit: Any,
    decoded: Mapping[int, Any],
    transfer_plan: Any | None,
) -> dict[int, int]:
    """Require exact source/cache compare signaling and precision ownership."""

    source_compares = tuple(
        effect
        for effect in unit.normalized_effects
        if effect.get("side") == "arm32_source"
        and str(effect.get("mnemonic", "")).lower().startswith(
            ("vcmp.", "vcmpe.")
        )
        and {
            str(item).lower() for item in effect.get("register_writes", ())
        }
        & {"fpscr", "fpscr_nzcv"}
    )
    cache_compares = tuple(
        instruction
        for offset, instruction in sorted(decoded.items())
        if unit.cache_start <= offset < unit.cache_end
        and instruction.mnemonic.lower() in {"fcmp", "fcmpe"}
    )
    if (
        (transfer_plan is not None
         and len(source_compares) != transfer_plan.source_compare_count)
        or len(cache_compares) != len(source_compares)
    ):
        raise MprojCacheError(
            "MPROJ_FP_FLAG_OWNERSHIP: source/cache compare count differs"
        )
    for source, cache_instruction in zip(source_compares, cache_compares):
        source_mnemonic = str(source.get("mnemonic", "")).lower()
        expected_cache_mnemonic = (
            "fcmpe" if source_mnemonic.startswith("vcmpe.") else "fcmp"
        )
        precision = source_mnemonic.rsplit(".", 1)[-1]
        register_prefix = {"f32": "s", "f64": "d"}.get(precision)
        operands = tuple(
            item.strip().lower()
            for item in cache_instruction.op_str.split(",")
        )
        if (
            cache_instruction.mnemonic.lower() != expected_cache_mnemonic
            or register_prefix is None
            or len(operands) != 2
            or not operands[0].startswith(register_prefix)
            or not (
                operands[1].startswith(register_prefix)
                or operands[1] in {"#0", "#0.0"}
            )
        ):
            raise MprojCacheError(
                "MPROJ_FP_FLAG_OWNERSHIP: compare signaling or precision differs"
            )
    return {
        int(instruction.address): ordinal
        for ordinal, instruction in enumerate(cache_compares)
    }

def _is_conditional_direct_jump(instruction: Any) -> bool:
    """Match the static closure's generic conditional-jump definition."""

    try:
        import capstone

        groups = {
            instruction.group_name(group)
            for group in instruction.groups
            if instruction.group_name(group)
        }
        has_immediate = any(
            operand.type == capstone.CS_OP_IMM
            for operand in instruction.operands
        )
    except (AttributeError, capstone.CsError):
        return False
    return (
        has_immediate
        and "jump" in groups
        and "call" not in groups
        and instruction.mnemonic.lower() != "b"
    )

def _arm64_memory_effective_address(engine: Any, instruction: Any) -> int:
    return _decoded_memory_effective_address(
        engine, instruction, architecture="aarch64"
    )

@dataclass(frozen=True, slots=True)
class _CacheVectorSlice:
    host_register: int
    host_name: str
    byte_offset: int
    width: int

@dataclass(frozen=True, slots=True)
class _CacheNativeVectorStackTransfer:
    """One exact transfer to or from the canonical vector stack image."""

    access_class: str
    host_slice: _CacheVectorSlice
    guest: str
    stack_offset: int

def _cache_native_vector_stack_transfer(
    instruction: Any,
) -> _CacheNativeVectorStackTransfer | None:
    """Decode a scalar S/D/Q transfer at its architectural stack offset."""

    import capstone

    mnemonic = instruction.mnemonic.lower()
    access_class = {
        "ldr": "read",
        "ldur": "read",
        "str": "write",
        "stur": "write",
    }.get(mnemonic)
    operands = tuple(instruction.operands)
    if (
        access_class is None
        or len(operands) != 2
        or operands[0].type != capstone.CS_OP_REG
        or operands[1].type != capstone.CS_OP_MEM
        or bool(getattr(instruction, "writeback", False))
    ):
        return None
    memory = operands[1].mem
    if (
        instruction.reg_name(memory.base).lower() != "sp"
        or int(memory.index) != 0
    ):
        return None
    host_name = instruction.reg_name(operands[0].reg).lower()
    host_shape = _host_vector_register(host_name)
    width = {"s": 4, "d": 8, "q": 16}.get(host_name[:1])
    offset = int(memory.disp)
    if (
        host_shape is None
        or width is None
        or host_shape[1] != width
        or offset < 0
        or offset % width
    ):
        return None
    guest_index = offset // width
    guest_limit = 16 if width == 16 else 32
    if guest_index >= guest_limit or offset + width > 256:
        return None
    return _CacheNativeVectorStackTransfer(
        access_class=access_class,
        host_slice=_CacheVectorSlice(host_shape[0], host_name, 0, width),
        guest=f"{host_name[0]}{guest_index}",
        stack_offset=offset,
    )

def _folded_vldr_literal_output(
    *,
    unit: Any,
    effect: Mapping[str, Any],
    instruction: Any,
    decoded: Mapping[int, Any] | None = None,
    validate_predicate_guard: bool = True,
) -> tuple[str, _CacheVectorSlice] | None:
    """Validate an exact immutable scalar literal represented by FMOV."""

    import capstone

    base, condition, precision = normalize_mproj_fp_mnemonic(
        str(effect.get("mnemonic", ""))
    )
    operands = tuple(
        item for item in effect.get("operands", ()) if isinstance(item, Mapping)
    )
    guest = (
        str(operands[0].get("name", "")).lower()
        if operands and operands[0].get("type") == "register"
        else ""
    )
    guest_shape = _vector_register_shape(guest)
    if (
        base != "vldr"
        or precision is not None
        or guest_shape is None
        or guest not in {
            str(name).lower() for name in effect.get("register_writes", ())
        }
        or guest in {
            str(name).lower() for name in effect.get("register_reads", ())
        }
        or instruction.mnemonic.lower() != "fmov"
    ):
        return None
    if condition is not None and validate_predicate_guard:
        if decoded is None:
            return None
        _validate_native_predicated_fp_sequence(
            condition=condition,
            first_offset=int(instruction.address),
            end_offset=int(instruction.address) + int(instruction.size),
            decoded=decoded,
            unit=unit,
        )
    width = guest_shape[1]
    native_operands = tuple(instruction.operands)
    if (
        width not in {4, 8}
        or len(native_operands) != 2
        or native_operands[0].type != capstone.CS_OP_REG
    ):
        return None
    host_name = instruction.reg_name(native_operands[0].reg).lower()
    host_shape = _host_vector_register(host_name)
    if (
        host_shape is None
        or host_shape[1] != width
        or host_name[:1] != ("s" if width == 4 else "d")
    ):
        return None
    source = native_operands[1]
    if source.type == capstone.CS_OP_REG:
        source_name = instruction.reg_name(source.reg).lower()
        if source_name != ("wzr" if width == 4 else "xzr"):
            return None
        native_bytes = bytes(width)
    elif source.type == capstone.CS_OP_FP:
        native_bytes = struct.pack("<f" if width == 4 else "<d", float(source.fp))
    else:
        return None

    contract_records = tuple(
        item
        for item in unit.normalized_effects
        if item.get("kind") == "immutable_literal_address_materialization"
        and str(item.get("source_effect_id", ""))
        == str(effect.get("effect_id", ""))
    )
    if len(contract_records) != 1:
        return None
    contract = MprojImmutableLiteralContract.from_record(contract_records[0])
    try:
        guest_pc = int(str(effect["guest_pc"]), 0)
        isa_state = str(effect["isa_state"])
    except (KeyError, TypeError, ValueError):
        return None
    if (
        contract.source_sha256 != unit.source_sha256
        or contract.source_effect_id != str(effect.get("effect_id", ""))
        or contract.guest_pc != guest_pc
        or contract.isa_state != isa_state
        or contract.destination_register != guest
        or contract.materialization_kind != "literal_value"
        or contract.addend != 0
        or contract.resulting_guest_value
        != int.from_bytes(contract.literal_bytes, "little")
        or contract.literal_bytes != native_bytes
    ):
        return None
    return guest, _CacheVectorSlice(host_shape[0], host_name, 0, width)

def _validate_native_predicated_fp_sequence(
    *,
    condition: str,
    first_offset: int,
    end_offset: int,
    decoded: Mapping[int, Any],
    unit: Any | None = None,
) -> None:
    """Require one exact inverse branch around a scalar FP definition."""

    aliases = {"hs": "cs", "lo": "cc"}
    inverse = {
        "eq": "ne", "ne": "eq", "cs": "cc", "cc": "cs",
        "mi": "pl", "pl": "mi", "vs": "vc", "vc": "vs",
        "hi": "ls", "ls": "hi", "ge": "lt", "lt": "ge",
        "gt": "le", "le": "gt",
    }
    source_condition = aliases.get(condition, condition)
    guards = tuple(
        candidate
        for candidate in decoded.values()
        if int(candidate.address) + int(candidate.size) == first_offset
        and _is_conditional_direct_jump(candidate)
    )
    guard = guards[0] if len(guards) == 1 else None
    native_condition = (
        aliases.get(
            guard.mnemonic.lower().removeprefix("b."),
            guard.mnemonic.lower().removeprefix("b."),
        )
        if guard is not None
        else None
    )
    complete_memory_group = False
    if (
        unit is not None
        and guard is not None
        and guard.operands
        and int(guard.operands[0].imm) > end_offset
        and native_condition == inverse.get(source_condition)
    ):
        accesses = tuple(
            access for access in unit.memory_accesses
            if end_offset <= int(access.get("cache_instruction_offset", -1))
            < int(guard.operands[0].imm)
            and str(access.get("source_condition", "al")) != "al"
        )
        if accesses:
            _validate_native_memory_guard(
                guard, accesses, decoded, cache_end=unit.cache_end,
                source_effects=unit.normalized_effects, unit=unit,
            )
            complete_memory_group = True
    if (
        guard is None
        or not guard.operands
        or int(guard.operands[0].imm) != end_offset and not complete_memory_group
        or native_condition != inverse.get(source_condition)
    ):
        raise MprojCacheError(
            "MPROJ_VECTOR_MAPPING: predicated FP inverse guard differs"
        )

class _GuestVectorWrites(set[str]):
    """A vector read is an entry value only if none of its bytes was written."""

    def __contains__(self, guest: object) -> bool:
        shape = _vector_register_shape(str(guest))
        if shape is None:
            return super().__contains__(guest)
        start, width = shape
        return any(
            other is not None
            and max(start, other[0]) < min(start + width, sum(other))
            for name in self
            for other in (_vector_register_shape(name),)
        )

class _CacheVectorDefinitions(dict[str, _CacheVectorSlice]):
    """Own the last host location of each architectural guest byte."""

    def __init__(self) -> None:
        super().__init__()
        self.definitions: dict[int, tuple[int, int]] = {}
        self.write_schedule: dict[int, dict[int, tuple[int, int]]] = {}
        self.executed_values: dict[int, int] | None = None

    def _replace_definition(
        self,
        guest: str,
        value: _CacheVectorSlice,
        conflict_reason: str,
    ) -> None:
        shape = _vector_register_shape(guest)
        if shape is None or shape[1] != value.width:
            raise MprojCacheError("MPROJ_VECTOR_MAPPING: definition shape differs")
        start, width = shape
        surviving = {
            offset: location for offset, location in self.definitions.items()
            if not start <= offset < start + width
        }
        for offset, (host, byte) in surviving.items():
            if host == value.host_register and value.byte_offset <= byte < value.byte_offset + width:
                raise MprojCacheError(f"MPROJ_VECTOR_MAPPING: {conflict_reason}")
        self.definitions = surviving
        self.definitions.update(
            (start + index, (value.host_register, value.byte_offset + index))
            for index in range(width)
        )
        super().__setitem__(guest, value)

    def __setitem__(self, guest: str, value: _CacheVectorSlice) -> None:
        self._replace_definition(
            guest, value, "output clobbers live guest bytes"
        )

    def record_live_mapping(
        self, guest: str, value: _CacheVectorSlice
    ) -> None:
        """Expose an entry mapping without treating it as a guest write."""
        if guest not in self:
            super().__setitem__(guest, value)

    def schedule_write(
        self,
        guest: str,
        value: _CacheVectorSlice,
        offset: int,
        conflict_reason: str = "output clobbers live guest bytes",
    ) -> None:
        """Bind a guest definition to its validated cache completion point."""
        self._replace_definition(guest, value, conflict_reason)
        start, width = _vector_register_shape(guest) or (0, 0)
        self.write_schedule.setdefault(offset, {}).update(
            (start + index, (value.host_register, value.byte_offset + index))
            for index in range(width)
        )

    def begin_execution(self, initial: bytes) -> None:
        # Internal unit entries may bind a guest vector only for a read (for
        # example, VST1 lowered through a temporary Q register) even when the
        # exit binding profile no longer names that guest.  Such bytes remain
        # architectural entry values.  Seed every validated mapping from the
        # entry image, then replace only source-owned writes at their proved
        # completion points.
        mapped_bytes = {
            byte
            for guest in self
            for shape in (_vector_register_shape(guest),)
            if shape is not None
            for byte in range(shape[0], shape[0] + shape[1])
        }
        mapped_bytes.update(
            byte
            for writes in self.write_schedule.values()
            for byte in writes
        )
        self.executed_values = {
            byte: initial[byte]
            for byte in mapped_bytes
        }

    def capture_completed(self, engine: Any, offset: int) -> None:
        """Capture cache-produced bytes; skipped definitions keep entry state."""
        from unicorn import arm64_const

        if self.executed_values is None:
            raise MprojCacheError("MPROJ_VECTOR_PROJECTION: execution was not initialized")
        writes = self.write_schedule.get(offset, {})
        values = {
            host: int(engine.reg_read(getattr(arm64_const, f"UC_ARM64_REG_Q{host}")))
            for host, _ in writes.values()
        }
        self.executed_values.update(
            (guest_byte, (values[host] >> (host_byte * 8)) & 0xFF)
            for guest_byte, (host, host_byte) in writes.items()
        )

    def capture_load_prefix(self, engine: Any, instruction: Any, *, prefix_bytes: int) -> None:
        """Project completed LD1 lanes from this cache engine's memory.

        Unicorn commits a Q register only after the whole structure load. Its
        fault context therefore lacks earlier D-sized lanes. The typed cache
        event contract gives the exact completed prefix, independently of ARM.
        """
        from .mproj_memory_events import cache_memory_events

        events = cache_memory_events(instruction)
        writes = self.write_schedule.get(int(instruction.address), {})
        hosts = {host for host, _ in writes.values()}
        if (self.executed_values is None or len(hosts) != 1 or not events
                or any(event.get("cache_mnemonic") != "ld1"
                       or event.get("fault_granularity") != "ordered-d-register-8-byte-v1"
                       or event.get("access_class") != "read"
                       or int(event.get("access_size", 0)) != 8 for event in events)
                or prefix_bytes not in range(0, sum(int(event["access_size"]) for event in events), 8)):
            raise MprojCacheError("MPROJ_VECTOR_PROJECTION: unsupported structure fault prefix")
        address = _arm64_memory_effective_address(engine, instruction)
        data = bytes(engine.mem_read(address, prefix_bytes)) if prefix_bytes else b""
        self.executed_values.update(
            (guest_byte, data[host_byte])
            for guest_byte, (_, host_byte) in writes.items()
            if host_byte < prefix_bytes
        )

    def matches(self, guest: str, value: _CacheVectorSlice) -> bool:
        shape = _vector_register_shape(guest)
        return bool(shape and shape[1] == value.width and all(
            self.definitions.get(shape[0] + index)
            == (value.host_register, value.byte_offset + index)
            for index in range(value.width)
        ))

def _validate_native_memory_guard(
    instruction: Any, accesses: tuple[Mapping[str, Any], ...],
    decoded: Mapping[int, Any], *, cache_end: int,
    source_effects: tuple[Mapping[str, Any], ...] = (),
    declared_target_offsets: frozenset[int] = frozenset(),
    unit: Any | None = None,
) -> None:
    """Admit a native inverse guard for one complete memory-event group.

    A bounded flag-neutral GPR companion is admitted only when its source
    effect, predicate, and operands match exactly.  Crucially this recognizer
    never changes flags or control flow.
    """
    import capstone

    if (
        not _is_conditional_direct_jump(instruction)
        or len(instruction.operands) != 1
        or instruction.operands[0].type != capstone.CS_OP_IMM
    ):
        raise MprojCacheError("MPROJ_MEMORY_PREDICATE: inverse branch is missing")
    inverse = {
        "eq": "ne", "ne": "eq", "cs": "cc", "cc": "cs",
        "mi": "pl", "pl": "mi", "vs": "vc", "vc": "vs",
        "hi": "ls", "ls": "hi", "ge": "lt", "lt": "ge",
        "gt": "le", "le": "gt",
    }
    group_keys = sorted({
        (
            int(item.get("cache_instruction_offset", -1)),
            str(item.get("source_effect_id", "")),
            {"hs": "cs", "lo": "cc"}.get(
                str(item.get("source_condition", "al")),
                str(item.get("source_condition", "al")),
            ),
        )
        for item in accesses
    })
    conditions = {item[2] for item in group_keys}
    if not group_keys or len(conditions) != 1:
        raise MprojCacheError("MPROJ_MEMORY_PREDICATE: guard group is ambiguous")
    condition = next(iter(conditions))
    from .mproj_memory_events import cache_memory_events

    complete_group = True
    for access_offset, effect, _ in group_keys:
        access = decoded.get(access_offset)
        ordered = tuple(sorted(
            (
                item for item in accesses
                if int(item.get("cache_instruction_offset", -1)) == access_offset
                and str(item.get("source_effect_id", "")) == effect
            ),
            key=lambda item: int(item.get("cache_event_subordinal", -1)),
        ))
        native_events = cache_memory_events(access) if access is not None else ()
        source_ordinals = tuple(
            ordinal
            for item in ordered
            for ordinal in range(
                int(item.get("source_event_subordinal", -1)),
                int(item.get("source_event_subordinal", -1))
                + int(item.get("source_event_count", 1)),
            )
        )
        complete_group = complete_group and bool(effect) and (
            len(native_events) == len(ordered)
            and tuple(
                int(item.get("cache_event_subordinal", -1)) for item in ordered
            ) == tuple(range(len(ordered)))
            and source_ordinals == tuple(range(len(source_ordinals)))
            and len({item.get("source_guest_pc") for item in ordered}) == 1
            and all(
                int(descriptor.get("access_size", -1))
                == int(native.get("access_size", -2))
                and descriptor.get("access_class") == native.get("access_class")
                and descriptor.get("fault_granularity")
                == native.get("fault_granularity")
                for descriptor, native in zip(
                    ordered, native_events, strict=True
                )
            )
        )
    first_access_offset, first_effect, _ = group_keys[0]
    last_access_offset = group_keys[-1][0]
    first_access = decoded.get(first_access_offset)
    last_access = decoded.get(last_access_offset)
    branch_condition = instruction.mnemonic.lower().removeprefix("b.")
    branch_condition = {"hs": "cs", "lo": "cc"}.get(branch_condition, branch_condition)
    target = int(instruction.operands[0].imm)
    companions_proved = (
        first_access_offset == instruction.address + instruction.size
        or _native_memory_guard_companions_match_source(
            instruction=instruction,
            access_offset=first_access_offset,
            condition=condition,
            source_effect_id=first_effect,
            decoded=decoded,
            source_effects=source_effects,
            unit=unit,
        )
    )
    # Every native memory operation and every intervening definition belongs
    # to this group. Hidden memory or control flow cannot be justified by the
    # presence of a later metadata access alone.
    group_offsets = {item[0] for item in group_keys}
    previous = instruction
    offset = int(instruction.address) + int(instruction.size)
    while offset <= last_access_offset:
        native = decoded.get(offset)
        if native is None or int(native.size) <= 0:
            complete_group = False
            break
        events = cache_memory_events(native)
        if events:
            if offset not in group_offsets:
                complete_group = False
                break
            if offset != int(previous.address) + int(previous.size):
                effect_id = next(item[1] for item in group_keys if item[0] == offset)
                companions_proved = companions_proved and (
                    _native_memory_guard_companions_match_source(
                        instruction=previous,
                        access_offset=offset,
                        condition=condition,
                        source_effect_id=effect_id,
                        decoded=decoded,
                        source_effects=source_effects,
                        unit=unit,
                    )
                )
            previous = native
        elif any(native.group(group) for group in (
            capstone.CS_GRP_JUMP, capstone.CS_GRP_CALL,
            capstone.CS_GRP_RET, capstone.CS_GRP_INT,
        )):
            complete_group = False
            break
        offset += int(native.size)
    local_skip = (
        last_access is not None
        and target == last_access_offset + last_access.size
        and target <= cache_end
    )
    # The same source predicate can also guard a following direct branch.
    # Its native lowering is an unconditional B immediately after the last
    # access, with the inverse guard joining immediately after that B.
    guarded_branch = decoded.get(
        last_access_offset + int(last_access.size)
    ) if last_access is not None else None
    arm_effects = tuple(
        effect for effect in source_effects
        if effect.get("side") == "arm32_source"
    )
    last_positions = tuple(
        index for index, effect in enumerate(arm_effects)
        if str(effect.get("effect_id", "")) == group_keys[-1][1]
    )
    next_source = (
        arm_effects[last_positions[0] + 1]
        if len(last_positions) == 1 and last_positions[0] + 1 < len(arm_effects)
        else {}
    )
    source_branch = next_source.get("control_flow") or {}
    guarded_source_branch = (
        guarded_branch is not None
        and guarded_branch.mnemonic.lower() == "b"
        and len(guarded_branch.operands) == 1
        and guarded_branch.operands[0].type == capstone.CS_OP_IMM
        and target == int(guarded_branch.address) + int(guarded_branch.size)
        and target <= cache_end
        and (
            int(guarded_branch.operands[0].imm) in declared_target_offsets
            or int(guarded_branch.operands[0].imm) in decoded
        )
        and source_branch.get("kind") == "conditional_direct_branch"
        and _arm_branch_condition(
            str(source_branch.get("mnemonic") or next_source.get("mnemonic") or "")
        ) == condition
    )
    combined_source_branch = (
        target in declared_target_offsets
        and _native_guard_combines_source_memory_and_branch(
            condition=condition,
            branch_condition=branch_condition,
            source_effect_ids=tuple(item[1] for item in group_keys),
            source_effects=source_effects,
        )
    )
    if (
        not complete_group
        or inverse.get(condition) != branch_condition
        or first_access is None
        or last_access is None
        or not companions_proved
        or not (local_skip or combined_source_branch or guarded_source_branch)
    ):
        raise MprojCacheError("MPROJ_MEMORY_PREDICATE: native guard is not proved")

def _native_guard_combines_source_memory_and_branch(
    *,
    condition: str,
    branch_condition: str,
    source_effect_ids: tuple[str, ...],
    source_effects: tuple[Mapping[str, Any], ...],
) -> bool:
    """Prove one native branch implements a predicate and its source branch."""

    aliases = {"hs": "cs", "lo": "cc"}
    inverse = {
        "eq": "ne", "ne": "eq", "cs": "cc", "cc": "cs",
        "mi": "pl", "pl": "mi", "vs": "vc", "vc": "vs",
        "hi": "ls", "ls": "hi", "ge": "lt", "lt": "ge",
        "gt": "le", "le": "gt",
    }
    condition = aliases.get(condition, condition)
    branch_condition = aliases.get(branch_condition, branch_condition)
    arm_effects = tuple(
        effect for effect in source_effects
        if effect.get("side") == "arm32_source"
    )
    positions: list[int] = []
    for effect_id in dict.fromkeys(source_effect_ids):
        matches = tuple(
            index for index, effect in enumerate(arm_effects)
            if str(effect.get("effect_id", "")) == effect_id
        )
        if len(matches) != 1:
            return False
        positions.append(matches[0])
    if (
        not positions
        or positions != list(range(positions[0], positions[0] + len(positions)))
        or positions[-1] + 1 >= len(arm_effects)
        or inverse.get(condition) != branch_condition
    ):
        return False
    branch = arm_effects[positions[-1] + 1]
    flow = branch.get("control_flow") or {}
    return (
        flow.get("kind") == "conditional_direct_branch"
        and _arm_branch_condition(
            str(flow.get("mnemonic") or branch.get("mnemonic") or "")
        ) == branch_condition
    )

def _native_memory_guard_companions_match_source(
    *,
    instruction: Any,
    access_offset: int,
    condition: str,
    source_effect_id: str,
    decoded: Mapping[int, Any],
    source_effects: tuple[Mapping[str, Any], ...],
    unit: Any | None = None,
) -> bool:
    """Prove every instruction between an inverse guard and its memory event."""

    import capstone

    companions = []
    offset = int(instruction.address) + int(instruction.size)
    while offset < access_offset:
        companion = decoded.get(offset)
        if companion is None or int(companion.size) <= 0:
            return False
        companions.append(companion)
        offset += int(companion.size)
    if offset != access_offset or not companions:
        return False

    arm_effects = tuple(
        effect
        for effect in source_effects
        if effect.get("side") == "arm32_source"
    )
    memory_indices = tuple(
        index
        for index, effect in enumerate(arm_effects)
        if str(effect.get("effect_id", "")) == source_effect_id
    )
    if len(memory_indices) != 1 or memory_indices[0] < len(companions):
        return False
    memory_index = memory_indices[0]
    paired_effects = arm_effects[
        memory_index - len(companions):memory_index
    ]

    def source_operand(operand: Mapping[str, Any]) -> tuple[str, int] | None:
        if (
            operand.get("shift_type", 0)
            or operand.get("shift_value", 0)
            or operand.get("shift_register")
        ):
            return None
        if operand.get("type") == "immediate":
            return "imm", int(operand.get("value", 0)) & 0xFFFF_FFFF
        if operand.get("type") != "register":
            return None
        register = _arm_gpr_index(str(operand.get("name", "")))
        return ("reg", register) if register is not None else None

    def cache_operand(
        native: Any, operand: Any
    ) -> tuple[str, int] | None:
        if operand.type == capstone.CS_OP_IMM:
            value = int(operand.imm)
            shift = getattr(operand, "shift", None)
            shift_type = int(getattr(shift, "type", 0))
            shift_value = int(getattr(shift, "value", 0))
            if shift_type:
                if shift_type != 1 or shift_value != 12:
                    return None
                value <<= shift_value
            return "imm", value & 0xFFFF_FFFF
        if operand.type != capstone.CS_OP_REG:
            return None
        name = native.reg_name(operand.reg).lower()
        if (
            len(name) < 2
            or name[0] != "w"
            or not name[1:].isdigit()
            or not 0 <= int(name[1:]) <= 14
        ):
            return None
        shift = getattr(operand, "shift", None)
        if int(getattr(shift, "type", 0)) or int(getattr(shift, "value", 0)):
            return None
        return "reg", int(name[1:])

    for effect, native in zip(paired_effects, companions, strict=True):
        mnemonic = str(effect.get("mnemonic", "")).lower()
        predicate = _predicated_effect_condition(mnemonic)
        if native.mnemonic.lower() == "fmov":
            if (
                unit is None or predicate != condition
                or _folded_vldr_literal_output(
                    unit=unit, effect=effect, instruction=native,
                    decoded=decoded, validate_predicate_guard=False,
                ) is None
            ):
                return False
            continue
        operation = mnemonic[:-2] if predicate is not None else mnemonic
        if operation == "movw":
            operation = "mov"
        if (
            predicate != condition
            or operation not in {"add", "sub", "mov", "orr"}
            or native.mnemonic.lower() != operation
            or bool((effect.get("flags") or {}).get("writes_nzcv"))
            or any(
                str(name).lower() in {"pc", "cpsr", "apsr", "nzcv"}
                for name in effect.get("register_writes", ())
            )
        ):
            return False
        expected = tuple(
            source_operand(operand)
            for operand in effect.get("operands", ())
            if isinstance(operand, Mapping)
        )
        observed = tuple(
            cache_operand(native, operand) for operand in native.operands
        )
        if not expected or None in expected or expected != observed:
            return False
    return True

def _folded_accumulator_input(
    effects: tuple[Mapping[str, Any], ...], index: int, guest: str, precision: str,
) -> str:
    """Prove an unconditional entry-value move into an expanded accumulator."""
    shape = _vector_register_shape(guest)
    assert shape is not None
    folding_barrier = False
    for prior_index in range(index - 1, -1, -1):
        prior = effects[prior_index]
        writes = _GuestVectorWrites(str(name).lower() for name in prior.get("register_writes", ()))
        base, condition, kind = normalize_mproj_fp_mnemonic(str(prior.get("mnemonic", "")))
        if guest in writes:
            operands = tuple(prior.get("operands", ()))
            if (
                base != "vmov" or condition is not None or kind != precision
                or len(operands) != 2
                or any(item.get("type") != "register" for item in operands)
                or str(operands[0].get("name", "")).lower() != guest
            ):
                raise MprojCacheError("MPROJ_VECTOR_MAPPING: accumulator definition is not an unconditional move")
            source = str(operands[1].get("name", "")).lower()
            if (_vector_register_shape(source) or (0, 0))[1] != shape[1]:
                raise MprojCacheError("MPROJ_VECTOR_MAPPING: accumulator move width differs")
            if any(source in _GuestVectorWrites(str(name).lower() for name in item.get("register_writes", ())) for item in effects[:prior_index]):
                raise MprojCacheError("MPROJ_VECTOR_MAPPING: folded accumulator source is not live at entry")
            if folding_barrier:
                raise MprojCacheError("MPROJ_VECTOR_MAPPING: accumulator folding crosses control or flags")
            return source
        if (
            any(str(name).lower() in {"pc", "cpsr", "apsr", "nzcv"} for name in prior.get("register_writes", ()))
            or base in {"b", "bx", "bl", "blx", "cbz", "cbnz", "tbb", "tbh", "cmp", "cmn", "tst", "teq", "vmrs"}
            or prior.get("control_flow")
        ):
            # A barrier prevents folding an earlier definition into this
            # accumulate. It does not invalidate an untouched entry value.
            # Continue scanning so a definition before the barrier cannot be
            # mistaken for an entry value either.
            folding_barrier = True
    return guest

def _cache_vector_mapping_is_compatible(
    mappings: Mapping[str, _CacheVectorSlice],
    guest: str,
    host_slice: _CacheVectorSlice,
) -> bool:
    """Reject host overlap unless both views name the same guest bytes."""

    guest_shape = _vector_register_shape(guest)
    if guest_shape is None:
        return False
    prior = mappings.get(guest)
    if prior is not None:
        return prior == host_slice
    guest_offset, _ = guest_shape
    for other_guest, other_slice in mappings.items():
        if other_slice.host_register != host_slice.host_register:
            continue
        overlap_start = max(other_slice.byte_offset, host_slice.byte_offset)
        overlap_end = min(
            other_slice.byte_offset + other_slice.width,
            host_slice.byte_offset + host_slice.width,
        )
        if overlap_start >= overlap_end:
            continue
        other_shape = _vector_register_shape(other_guest)
        if other_shape is None or (
            guest_offset - host_slice.byte_offset
            != other_shape[0] - other_slice.byte_offset
        ):
            return False
    return True

def _host_vector_register(name: str) -> tuple[int, int] | None:
    """Return an AArch64 SIMD register index and architectural view width."""

    normalized = str(name).lower()
    if len(normalized) < 2 or normalized[0] not in {"h", "s", "d", "q", "v"}:
        return None
    if not normalized[1:].isdigit():
        return None
    index = int(normalized[1:])
    if not 0 <= index < 32:
        return None
    return index, {"h": 2, "s": 4, "d": 8, "q": 16, "v": 16}[normalized[0]]

def _aarch64_gpr_index(name: str) -> int | None:
    """Return the architectural index of an ordinary AArch64 W/X register."""

    normalized = str(name).lower()
    if (
        len(normalized) < 2
        or normalized[0] not in {"w", "x"}
        or not normalized[1:].isdigit()
    ):
        return None
    index = int(normalized[1:])
    return index if 0 <= index < 31 else None

def _cache_joined_gpr_pair_matches(
    *,
    decoded: Mapping[int, Any],
    cache_start: int,
    before_offset: int,
    joined_register: str,
    low_guest: str,
    high_guest: str,
) -> bool:
    """Prove the exact low/high word construction used by a split ARM VMOV."""

    import capstone

    low_index = _arm_gpr_index(low_guest)
    high_index = _arm_gpr_index(high_guest)
    joined_index = _aarch64_gpr_index(joined_register)
    if low_index is None or high_index is None or joined_index is None:
        return False
    candidates = tuple(
        instruction
        for offset, instruction in sorted(decoded.items())
        if cache_start <= offset < before_offset
    )
    if not candidates:
        # Register adjacency is not a packed-value entry contract.
        return False
    instruction = candidates[-1]
    registers = tuple(
        instruction.reg_name(operand.reg).lower()
        for operand in instruction.operands
        if operand.type == capstone.CS_OP_REG
    )
    if instruction.mnemonic.lower() != "orr" or len(registers) != 3:
        return False
    shift = getattr(instruction.operands[2], "shift", None)
    return (
        _aarch64_gpr_index(registers[0]) == joined_index
        and _aarch64_gpr_index(registers[1]) == low_index
        and _aarch64_gpr_index(registers[2]) == high_index
        and int(getattr(shift, "type", 0)) == 1
        and int(getattr(shift, "value", 0)) == 32
    )

def _merge_vector_live_values(
    mappings: tuple[tuple[str, _CacheVectorSlice], ...] | list[tuple[str, _CacheVectorSlice]], vector_image: bytes,
) -> dict[int, tuple[int, int]]:
    """Merge entry slices using their true overlap and architectural ownership."""
    values: dict[int, tuple[int, int]] = {}
    owners: dict[tuple[int, int], int] = {}
    for guest, host_slice in mappings:
        shape = _vector_register_shape(guest)
        if shape is None or shape[1] != host_slice.width:
            raise MprojCacheError("MPROJ_VECTOR_MAPPING: live slice shape differs")
        start, width = shape
        for index in range(width):
            location = (host_slice.host_register, host_slice.byte_offset + index)
            if owners.setdefault(location, start + index) != start + index:
                raise MprojCacheError("MPROJ_VECTOR_MAPPING: live slice provenance conflicts")
        shift = host_slice.byte_offset * 8
        mask = ((1 << (width * 8)) - 1) << shift
        shifted = int.from_bytes(vector_image[start:start + width], "little") << shift
        previous, previous_mask = values.get(host_slice.host_register, (0, 0))
        if (previous ^ shifted) & (previous_mask & mask):
            raise MprojCacheError("MPROJ_VECTOR_MAPPING: live slice values conflict")
        values[host_slice.host_register] = ((previous & ~mask) | shifted, previous_mask | mask)
    return values

def validate_mproj_fp_unit_execution_shape(
    *,
    unit: Any,
    cache: MprojCache,
    binding_profile: MprojDecodedBindingProfile | None = None,
) -> None:
    """Run the runner's static mapping proof without creating an emulator."""
    import capstone
    from .mproj_fp_semantics import is_exact_vmrs_nzcv_transfer

    if unit.cache_sha256 != cache.sha256:
        raise MprojCacheError("MPROJ_FP_SHAPE: cache identity differs")
    fragment = cache.fragments[unit.owner_fragment_index]
    start = fragment.code_offset_instructions * 4
    if not start <= unit.cache_start < unit.cache_end <= start + len(fragment.code):
        raise MprojCacheError("MPROJ_FP_SHAPE: cache range differs")
    decoder = capstone.Cs(capstone.CS_ARCH_ARM64, capstone.CS_MODE_LITTLE_ENDIAN)
    decoder.detail = True
    code = fragment.code[unit.cache_start - start:unit.cache_end - start]
    decoded = {item.address: item for item in decoder.disasm(code, unit.cache_start)}
    if sum(item.size for item in decoded.values()) != len(code):
        raise MprojCacheError("MPROJ_FP_SHAPE: cache decode is incomplete")
    transfers = sum(is_exact_vmrs_nzcv_transfer(effect) for effect in unit.normalized_effects)
    if transfers != len(source_fp_immediate_transfer_ordinals(unit.normalized_effects)):
        raise MprojCacheError("MPROJ_FP_SHAPE: unproved VMRS transfer cutpoint")
    stack_delta = stack_delta_min = stack_delta_max = 0
    for effect in (
        item for item in unit.normalized_effects
        if item.get("side") == "arm32_source"
        and "sp" in {str(name).lower() for name in item.get("register_writes", ())}
    ):
        mnemonic = str(effect.get("mnemonic", "")).lower()
        operands = tuple(effect.get("operands", ()))
        if (
            mnemonic not in {"add", "sub"}
            or len(operands) != 3
            or any(not isinstance(item, Mapping) for item in operands)
            or tuple(str(item.get("name", "")).lower() for item in operands[:2])
            != ("sp", "sp")
            or operands[2].get("type") != "immediate"
        ):
            stack_delta = 0
            break
        value = int(operands[2].get("value", 0))
        stack_delta += value if mnemonic == "add" else -value
        stack_delta_min = min(stack_delta_min, stack_delta)
        stack_delta_max = max(stack_delta_max, stack_delta)
    if stack_delta_max - stack_delta_min >= GUEST_REGION_SIZE:
        raise MprojCacheError("MPROJ_FP_SHAPE: stack span exceeds bounded mapping")
    _validate_fp_transfer_cache_shape(unit, decoded, None)
    predicated_groups: dict[tuple[str, int, str], list[Mapping[str, Any]]] = {}
    for access in unit.memory_accesses:
        condition = str(access.get("source_condition", "al"))
        if condition == "al":
            continue
        key = (
            str(access.get("source_effect_id", "")),
            int(access.get("cache_instruction_offset", -1)),
            condition,
        )
        predicated_groups.setdefault(key, []).append(access)
    for (_, access_offset, _), accesses in predicated_groups.items():
        guards = tuple(
            instruction
            for instruction in decoded.values()
            if _is_conditional_direct_jump(instruction)
            and instruction.operands
            and instruction.operands[0].type == capstone.CS_OP_IMM
            and instruction.address + instruction.size <= access_offset
            < int(instruction.operands[0].imm)
        )
        if len(guards) != 1:
            raise MprojCacheError("MPROJ_FP_SHAPE: predicated memory guard is outside unit")
        _validate_native_memory_guard(
            guards[0], tuple(accesses), decoded, cache_end=unit.cache_end,
            source_effects=unit.normalized_effects,
        )
    binding_indices = {
        int(cutpoint.key.bindings_index)
        for cutpoint in unit.entry_cutpoints
        if cutpoint.side.value == "aarch64_cache"
    }
    if (
        len(binding_indices) != 1
        or not 0 <= next(iter(binding_indices), -1) < len(cache.binding_profiles)
    ):
        raise MprojCacheError("MPROJ_FP_SHAPE: entry binding is ambiguous")
    binding_index = next(iter(binding_indices))
    if binding_profile is None:
        binding_profile = _decode_mproj_binding_profile_cached(
            cache.binding_profiles[binding_index], binding_index
        )
    elif binding_profile.index != binding_index:
        raise MprojCacheError("MPROJ_FP_SHAPE: entry binding differs")
    _materialize_cache_unit_vector_live_ins(
        engine=None,
        unit=unit,
        decoded=decoded,
        vector_image=bytes(256),
        binding_profile=binding_profile,
    )

@lru_cache(maxsize=4096)
def _decode_mproj_binding_profile_cached(
    profile: Any, index: int
) -> MprojDecodedBindingProfile:
    return decode_mproj_binding_profile(profile, index=index)

def _match_cache_half_conversion(
    effect: Mapping[str, Any], instructions: tuple[Any, ...],
) -> tuple[int, list[tuple[str, _CacheVectorSlice]], tuple[str, _CacheVectorSlice]]:
    """Prove FCVT plus the packed-half extraction or preserving insertion."""
    import capstone
    from capstone.arm64_const import ARM64_VAS_1H

    def fail() -> None:
        raise MprojCacheError("MPROJ_VECTOR_MAPPING: half conversion lowering differs")

    def registers(instruction: Any) -> tuple[str, ...]:
        return tuple(instruction.reg_name(o.reg).lower() for o in instruction.operands
                     if o.type == capstone.CS_OP_REG)

    def slice_for(name: str, width: int) -> _CacheVectorSlice:
        host = _host_vector_register(name)
        if host is None:
            fail()
        assert host is not None
        return _CacheVectorSlice(host[0], name, 0, width)

    base, _, suffix = normalize_mproj_fp_mnemonic(str(effect["mnemonic"]))
    destination_type, source_type = (suffix or "").split(".")
    destination, source = (str(o["name"]).lower() for o in effect["operands"])
    narrow = destination_type == "f16"
    lane = int(base == "vcvtt")
    count = 2 if narrow or lane else 1
    if len(instructions) < count:
        fail()
    sequence = instructions[:count]
    if any(b.address != a.address + a.size for a, b in zip(sequence, sequence[1:])):
        fail()
    convert = sequence[0] if narrow or not lane else sequence[1]
    names = registers(convert)
    wide = source_type if narrow else destination_type
    prefix, width = ("d", 8) if wide == "f64" else ("s", 4)
    if (convert.mnemonic.lower() != "fcvt" or len(names) != 2
            or len(convert.operands) != 2
            or not names[int(narrow)].startswith(prefix)
            or not names[int(not narrow)].startswith("h")):
        fail()
    if narrow:
        insert = sequence[1]
        inserted = registers(insert)
        if (insert.mnemonic.lower() not in {"mov", "ins"} or len(inserted) != 2
                or len(insert.operands) != 2
                or any(o.vas != ARM64_VAS_1H for o in insert.operands)
                or tuple(o.vector_index for o in insert.operands) != (lane, 0)
                or inserted[1] != "v" + names[0][1:]
                or inserted[0] == inserted[1]):
            fail()
        output = slice_for(inserted[0], 4)
        # Seed the entire Sd so that the non-selected half survives INS.
        return count, [(source, slice_for(names[1], width)), (destination, output)], (destination, output)
    if lane:
        extract = sequence[0]
        extracted = registers(extract)
        if (extract.mnemonic.lower() not in {"mov", "dup"} or len(extracted) != 2
                or len(extract.operands) != 2 or extracted[0] != names[1]
                or extract.operands[1].vas != ARM64_VAS_1H
                or extract.operands[1].vector_index != 1):
            fail()
        source_host = extracted[1]
    else:
        source_host = names[1]
    return count, [(source, slice_for(source_host, 4))], (destination, slice_for(names[0], width))

def _match_cache_fixed_conversion(
    effect: Mapping[str, Any], instructions: tuple[Any, ...], decoded: Mapping[int, Any],
) -> tuple[int, list[tuple[str, _CacheVectorSlice]], tuple[str, _CacheVectorSlice]]:
    """Prove scaled scalar conversion, integer width, and required RN scope.

    A 16-bit destination needs saturation and IOC semantics, not truncation or
    SQXTN (which reports QC). Such output lowerings are deliberately unadmitted.
    """
    import capstone
    from capstone.arm64_const import ARM64_SYSREG_FPCR

    def fail(reason: str = "lowering differs") -> None:
        raise MprojCacheError(f"MPROJ_VECTOR_MAPPING: fixed conversion {reason}")

    def names(instruction: Any) -> tuple[str, ...]:
        return tuple(instruction.reg_name(o.reg).lower() for o in instruction.operands
                     if o.type == capstone.CS_OP_REG)

    def at(address: int) -> Any:
        instruction = decoded.get(address)
        if instruction is None:
            fail()
        return instruction

    _, _, suffix = normalize_mproj_fp_mnemonic(str(effect["mnemonic"]))
    destination_type, source_type = (suffix or "").split(".")
    to_float = destination_type.startswith("f")
    floating = destination_type if to_float else source_type
    fixed = source_type if to_float else destination_type
    signed, bits = fixed.startswith("s"), int(fixed[1:])
    if not to_float and bits != 32:
        fail("16-bit saturation is unsupported")
    width = 8 if floating == "f64" else 4
    guest = str(effect["operands"][0]["name"]).lower()
    scale = int(effect["operands"][2]["value"])
    if not instructions:
        fail()
    start = instructions[0].address
    current = at(start)
    input_host = None
    bridged = width == 8 or bits == 16
    bridge_register = None
    if to_float and bridged:
        regs = names(current)
        if (current.mnemonic.lower() != "fmov" or len(regs) != 2
                or not regs[0].startswith("w") or not regs[1].startswith("s")
                or not 16 <= (_aarch64_gpr_index(regs[0]) or 0) <= 18):
            fail("input bridge differs")
        bridge_register, input_host = regs
        current = at(current.address + 4)
        if bits == 16:
            if (current.mnemonic.lower() != ("sxth" if signed else "uxth")
                    or names(current) != (bridge_register, bridge_register)):
                fail("input extension differs")
            current = at(current.address + 4)
    operation = ("scvtf" if signed else "ucvtf") if to_float else ("fcvtzs" if signed else "fcvtzu")
    regs = names(current)
    if (current.mnemonic.lower() != operation or len(regs) != 2
            or len(current.operands) != 3
            or current.operands[2].type != capstone.CS_OP_IMM
            or current.operands[2].imm != scale):
        fail("scale or operation differs")
    prefix = "d" if width == 8 else "s"
    if to_float:
        if (not regs[0].startswith(prefix)
                or (regs[1] != bridge_register if bridged else not regs[1].startswith("s"))):
            fail("precision differs")
        input_host = input_host or regs[1]
        output_host = regs[0]
        end = current.address + 4
        if width == 4 and bits == 32:
            # Fixed->F32 rounds to nearest regardless of FPSCR.RMode. Require
            # an actual native save/clear/restore scope; never repair a plain
            # SCVTF by silently changing emulator controls.
            save, clear, set_rn, restore = (at(current.address + delta) for delta in (-12, -8, -4, 4))
            saved, cleared = names(save), names(clear)
            if (save.mnemonic.lower() != "mrs" or len(saved) != 1
                    or len(save.operands) != 2 or save.operands[1].reg != ARM64_SYSREG_FPCR
                    or clear.mnemonic.lower() != "and" or len(cleared) != 2
                    or len(clear.operands) != 3 or cleared[1] != saved[0]
                    or clear.operands[2].type != capstone.CS_OP_IMM
                    or clear.operands[2].imm & 0xFFFFFFFFFFFFFFFF != 0xFFFFFFFFFF3FFFFF
                    or cleared[0] == saved[0]
                    or any(not n.startswith("x") or not 16 <= (_aarch64_gpr_index(n) or 0) <= 18
                           for n in (saved[0], cleared[0]))
                    or set_rn.mnemonic.lower() != "msr" or names(set_rn) != (cleared[0],)
                    or len(set_rn.operands) != 2 or set_rn.operands[0].reg != ARM64_SYSREG_FPCR
                    or restore.mnemonic.lower() != "msr" or names(restore) != saved
                    or len(restore.operands) != 2 or restore.operands[0].reg != ARM64_SYSREG_FPCR):
                fail("round-to-nearest scope is missing")
            end += 4
    else:
        if not regs[1].startswith(prefix):
            fail("precision differs")
        input_host = regs[1]
        end = current.address + 4
        if width == 4:
            if not regs[0].startswith("s"):
                fail("output width differs")
            output_host = regs[0]
        else:
            if not regs[0].startswith("w") or not 16 <= (_aarch64_gpr_index(regs[0]) or 0) <= 18:
                fail("output bridge differs")
            integer = "x" + regs[0][1:]
            if signed:
                extension = at(end)
                if extension.mnemonic.lower() != "sxtw" or names(extension) != (integer, regs[0]):
                    fail("output extension differs")
                end += 4
            move = at(end)
            moved = names(move)
            if (move.mnemonic.lower() != "fmov" or len(moved) != 2
                    or not moved[0].startswith("d") or moved[1] != integer):
                fail("output bridge differs")
            output_host = moved[0]
            end += 4
    count = sum(start <= i.address < end for i in instructions)
    source_slice = _CacheVectorSlice(int(input_host[1:]), input_host, 0, width)
    destination_slice = _CacheVectorSlice(int(output_host[1:]), output_host, 0, width)
    return count, [(guest, source_slice)], (guest, destination_slice)

def _materialize_cache_unit_vector_live_ins(
    *,
    engine: Any,
    unit: Any,
    decoded: Mapping[int, Any],
    vector_image: bytes,
    binding_profile: MprojDecodedBindingProfile | None = None,
) -> dict[str, _CacheVectorSlice]:
    """Populate SIMD temporaries live at an internal paired-unit entry."""

    import capstone
    from unicorn import arm64_const

    from .mproj_fp_semantics import validate_mproj_fp_source_shapes
    validate_mproj_fp_source_shapes(unit.normalized_effects)

    semantic_names = {
        "vldr": {"ldr", "ldur"},
        "vstr": {"str", "stur"},
        "vld1": {"ld1"},
        "vst1": {"st1"},
        "vsub": {"fsub"},
        "vadd": {"fadd"},
        "vmul": {"fmul"},
        "vdiv": {"fdiv"},
        "vabs": {"fabs"},
        "vneg": {"fneg"},
        "vnmul": {"fnmul"},
        "vsqrt": {"fsqrt"},
        "vcmp": {"fcmp"},
        "vcmpe": {"fcmpe"},
        "vdup": {"dup"},
        "vmov": {"fcsel", "fmov", "mov", "movi"},
        "vcvt": {"fcvt", "fcvtzs", "fcvtzu", "scvtf", "ucvtf"},
        "vcvtb": {"fcvt"},
        "vcvtt": {"fcvt"},
        "vfma": {"fmadd"},
        "vfms": {"fmsub"},
        "vfnma": {"fnmadd"},
        "vfnms": {"fnmsub"},
    }

    def source_vector_names(effect: Mapping[str, Any]) -> list[str]:
        return [
            str(item.get("name", "")).lower()
            for item in effect.get("operands", ())
            if isinstance(item, Mapping)
            and item.get("type") == "register"
            and _vector_register_shape(str(item.get("name", ""))) is not None
        ]

    def cache_vector_names(instruction: Any) -> list[str]:
        return [
            instruction.reg_name(item.reg).lower()
            for item in instruction.operands
            if item.type == capstone.CS_OP_REG
            and _host_vector_register(instruction.reg_name(item.reg)) is not None
        ]

    def source_semantic_mnemonic(effect: Mapping[str, Any]) -> str:
        mnemonic = str(effect.get("mnemonic", "")).lower()
        return normalize_mproj_fp_mnemonic(mnemonic)[0]

    source_effects = tuple(
        item
        for item in unit.normalized_effects
        if item.get("side") == "arm32_source"
        and source_vector_names(item)
        and source_semantic_mnemonic(item) in {*semantic_names, "vmla", "vmls", "vnmla", "vnmls"}
    )
    cache_instructions = tuple(
        instruction
        for offset, instruction in sorted(decoded.items())
        if unit.cache_start <= offset < unit.cache_end
        and cache_vector_names(instruction)
    )
    composite_mappings = _materialize_composite_cache_vector_live_ins(
        engine=engine,
        source_effects=tuple(
            item
            for item in unit.normalized_effects
            if item.get("side") == "arm32_source"
        ),
        cache_instructions=cache_instructions,
        vector_image=vector_image,
    )
    if not source_effects:
        return _CacheVectorDefinitions()
    cursor = 0
    written: set[str] = _GuestVectorWrites()
    folded_source_effects: set[int] = set()
    folded_accumulator_sources: dict[int, str] = {}
    live_mappings: list[tuple[str, _CacheVectorSlice]] = []
    projection_mappings = _CacheVectorDefinitions()
    host_provenance: dict[tuple[int, int], tuple[int, str]] = {}

    def host_slice_matches_guest(
        guest: str, host_slice: _CacheVectorSlice
    ) -> bool:
        guest_shape = _vector_register_shape(guest)
        return bool(
            guest_shape
            and guest_shape[1] == host_slice.width
            and all(
                host_provenance.get(
                    (host_slice.host_register, host_slice.byte_offset + index)
                , (-1, "unknown"))[0] == guest_shape[0] + index
                for index in range(host_slice.width)
            )
        )

    def record_host_provenance(
        guest: str,
        host_slice: _CacheVectorSlice,
        *,
        overwrite: bool,
        source: str,
    ) -> None:
        guest_shape = _vector_register_shape(guest)
        if guest_shape is None or guest_shape[1] != host_slice.width:
            raise MprojCacheError(
                "MPROJ_VECTOR_MAPPING: native stack transfer width differs"
            )
        if overwrite:
            host_provenance.update(
                ((host_slice.host_register, byte), (-1, source))
                for byte in range(16)
            )
        for index in range(host_slice.width):
            location = (
                host_slice.host_register,
                host_slice.byte_offset + index,
            )
            expected = guest_shape[0] + index
            prior = host_provenance.get(location)
            if (
                not overwrite
                and prior is not None
                and prior[0] != expected
                and prior[1] == "stack"
            ):
                raise MprojCacheError(
                    "MPROJ_VECTOR_MAPPING: native stack reload provenance differs"
                )
            host_provenance[location] = (expected, source)

    for binding in (binding_profile.vector_bindings if binding_profile else ()):
        record_host_provenance(
            f"{binding.guest_view.value}{binding.guest_index}",
            _CacheVectorSlice(
                binding.host_register,
                f"{binding.guest_view.value}{binding.host_register}",
                0,
                binding.byte_size,
            ),
            overwrite=False,
            source="binding",
        )

    def accept_native_stack_transfer(instruction: Any) -> bool:
        transfer = _cache_native_vector_stack_transfer(instruction)
        if transfer is None:
            return False
        if transfer.access_class == "read":
            record_host_provenance(
                transfer.guest,
                transfer.host_slice,
                overwrite=True,
                source="stack",
            )
        elif not host_slice_matches_guest(transfer.guest, transfer.host_slice):
            guest_shape = _vector_register_shape(transfer.guest)
            assert guest_shape is not None
            hard_conflict = any(
                prior is not None
                and prior[1] in {"semantic", "stack"}
                and prior[0] != guest_shape[0] + index
                for index in range(transfer.host_slice.width)
                for prior in (
                    host_provenance.get(
                        (
                            transfer.host_slice.host_register,
                            transfer.host_slice.byte_offset + index,
                        )
                    ),
                )
            )
            if transfer.guest in written or hard_conflict:
                raise MprojCacheError(
                    "MPROJ_VECTOR_MAPPING: native stack store provenance differs"
                )
            # An internal unit entry may begin after the allocator assigned a
            # live guest value to this host register.  The exact canonical
            # store offset proves that entry relation, so materialize it just
            # as for an arithmetic live-in.
            live_mappings.append((transfer.guest, transfer.host_slice))
            projection_mappings.record_live_mapping(
                transfer.guest, transfer.host_slice
            )
            record_host_provenance(
                transfer.guest,
                transfer.host_slice,
                overwrite=True,
                source="stack",
            )
        return True

    def instruction_register_names(instruction: Any) -> tuple[str, ...]:
        return tuple(
            instruction.reg_name(operand.reg).lower()
            for operand in instruction.operands
            if operand.type == capstone.CS_OP_REG
        )

    def exact_host_slice(
        instruction: Any, name: str, width: int
    ) -> _CacheVectorSlice | None:
        shape = _host_vector_register(name)
        if shape is None:
            return None
        if shape[1] == width:
            return _CacheVectorSlice(shape[0], name, 0, width)
        if name.startswith("v"):
            lane_match = re.search(
                rf"\b{re.escape(name)}\.s\[0\]",
                instruction.op_str.lower(),
            )
            if lane_match is not None and width == 4:
                return _CacheVectorSlice(shape[0], name, 0, width)
            match = re.search(
                rf"\b{re.escape(name)}\.(\d+)([bhsd])\b",
                instruction.op_str.lower(),
            )
            if match is not None:
                lane_width = {"b": 1, "h": 2, "s": 4, "d": 8}[
                    match.group(2)
                ]
                if int(match.group(1)) * lane_width == width:
                    return _CacheVectorSlice(shape[0], name, 0, width)
        return None

    def replace_projection(
        guest: str, host_slice: _CacheVectorSlice, reason: str,
        *, completion_offset: int | None = None,
    ) -> None:
        offset = (int(cache_instructions[cursor - 1].address)
                  if completion_offset is None else completion_offset)
        projection_mappings.schedule_write(
            guest, host_slice, offset, conflict_reason=reason
        )
        record_host_provenance(
            guest, host_slice, overwrite=True, source="semantic"
        )

    def bind_input(
        guest: str, host_slice: _CacheVectorSlice, reason: str
    ) -> None:
        record_host_provenance(
            guest, host_slice, overwrite=False, source="semantic"
        )
        if guest in written:
            if not projection_mappings.matches(guest, host_slice):
                raise MprojCacheError(f"MPROJ_VECTOR_MAPPING: {reason}")
        else:
            live_mappings.append((guest, host_slice))
            projection_mappings.record_live_mapping(guest, host_slice)

    conversion_opcodes = {
        "f32.f64": "fcvt",
        "f64.f32": "fcvt",
        "f32.s32": "scvtf",
        "f32.u32": "ucvtf",
        "f64.s32": "scvtf",
        "s32.f32": "fcvtzs",
        "s32.f64": "fcvtzs",
        "u32.f32": "fcvtzu",
        "u32.f64": "fcvtzu",
    }

    for effect_index, effect in enumerate(source_effects):
        if effect_index in folded_source_effects:
            written.update(
                str(item).lower()
                for item in effect.get("register_writes", ())
            )
            continue
        source_mnemonic = source_semantic_mnemonic(effect)
        _, source_condition, source_type = normalize_mproj_fp_mnemonic(
            str(effect.get("mnemonic", ""))
        )
        if source_mnemonic in {"vcvtb", "vcvtt"}:
            # A half conversion owns its extraction/insertion too. In
            # particular, FCVT H alone does not preserve the other half of Sd.
            count, inputs, output = _match_cache_half_conversion(
                effect, cache_instructions[cursor:]
            )
            for guest, host_slice in inputs:
                bind_input(guest, host_slice, "half conversion input provenance differs")
            if count == 2:
                temporary = cache_instructions[cursor]
                temporary_host = _host_vector_register(temporary.reg_name(temporary.operands[0].reg))
                destination_shape = _vector_register_shape(output[0])
                assert temporary_host is not None and destination_shape is not None
                if any(host == temporary_host[0]
                       and not destination_shape[0] <= offset < sum(destination_shape)
                       for offset, (host, _) in projection_mappings.definitions.items()):
                    raise MprojCacheError("MPROJ_VECTOR_MAPPING: half temporary clobbers live guest bytes")
            replace_projection(*output, "half conversion output conflicts",
                               completion_offset=int(cache_instructions[cursor + count - 1].address))
            written.add(output[0])
            cursor += count
            continue
        if source_mnemonic == "vcvt" and len(effect.get("operands", ())) == 3:
            count, inputs, output = _match_cache_fixed_conversion(
                effect, cache_instructions[cursor:],
                {offset: i for offset, i in decoded.items()
                 if unit.cache_start <= offset < unit.cache_end},
            )
            for guest, host_slice in inputs:
                bind_input(guest, host_slice, "fixed conversion input provenance differs")
            replace_projection(*output, "fixed conversion output conflicts",
                               completion_offset=int(cache_instructions[cursor + count - 1].address))
            written.add(output[0])
            cursor += count
            continue
        if source_mnemonic in {"vmla", "vmls", "vnmla", "vnmls"}:
            while cursor < len(cache_instructions) and accept_native_stack_transfer(
                cache_instructions[cursor]
            ):
                cursor += 1
            count, inputs, output = _match_cache_expanded_accumulate(
                effect, cache_instructions[cursor:]
            )
            for operand_index, (guest, host_slice) in enumerate(inputs):
                if operand_index == 0:
                    guest = folded_accumulator_sources.get(id(effect), guest)
                bind_input(guest, host_slice, "expanded input provenance differs")
            # The product (and optional negation) is a temporary, not a guest
            # definition. It may not destroy a previously proved guest value.
            for temporary in cache_instructions[cursor:cursor + count - 1]:
                host = _host_vector_register(
                    temporary.reg_name(temporary.operands[0].reg)
                )
                assert host is not None
                if any(location[0] == host[0]
                       for location in projection_mappings.definitions.values()):
                    raise MprojCacheError(
                        "MPROJ_VECTOR_MAPPING: expanded temporary clobbers live guest bytes"
                    )
            cursor += count
            replace_projection(*output, "expanded output conflicts")
            written.add(output[0])
            continue
        strict_scalar = source_mnemonic in {
            "vabs", "vadd", "vcmp", "vcmpe", "vdiv", "vmul",
            "vneg", "vnmul", "vsqrt", "vsub",
        }
        if (
            source_mnemonic == "vmov"
            and source_type is None
            and source_condition is None
            and effect_index + 1 < len(source_effects)
        ):
            operands = tuple(
                item
                for item in effect.get("operands", ())
                if isinstance(item, Mapping)
            )
            following = source_effects[effect_index + 1]
            following_base, following_condition, following_type = (
                normalize_mproj_fp_mnemonic(
                    str(following.get("mnemonic", ""))
                )
            )
            following_vectors = source_vector_names(following)
            destination_name = (
                str(operands[0].get("name", "")).lower()
                if operands else ""
            )
            if (
                len(operands) == 2
                and operands[0].get("type") == "register"
                and operands[1].get("type") == "register"
                and (_vector_register_shape(destination_name) or (0, 0))[1] == 4
                and _vector_register_shape(str(operands[1].get("name", "")))
                is None
                and following_base == "vcvt"
                and following_condition is None
                and following_type in conversion_opcodes
                and len(following_vectors) == 2
                and following_vectors[1] == destination_name
            ):
                expected = conversion_opcodes[following_type]
                conversion_index = next(
                    (
                        index
                        for index in range(cursor, len(cache_instructions))
                        if cache_instructions[index].mnemonic.lower() == expected
                    ),
                    None,
                )
                earlier_move = next(
                    (
                        index
                        for index in range(
                            cursor,
                            conversion_index
                            if conversion_index is not None
                            else cursor,
                        )
                        if cache_instructions[index].mnemonic.lower()
                        in semantic_names["vmov"]
                    ),
                    None,
                )
                if conversion_index is not None and earlier_move is None:
                    registers = instruction_register_names(
                        cache_instructions[conversion_index]
                    )
                    if (
                        len(registers) == 2
                        and _host_vector_register(registers[1]) is None
                        and registers[1].startswith("w")
                        and registers[1][1:].isdigit()
                        and _arm_gpr_index(
                            str(operands[1].get("name", ""))
                        )
                        == int(registers[1][1:])
                    ):
                        written.add(following_vectors[1])
                        continue

        if source_mnemonic == "vmov" and source_type in {"f32", "f64"}:
            move_vectors = source_vector_names(effect)
            full_effects = tuple(
                item
                for item in unit.normalized_effects
                if item.get("side") == "arm32_source"
            )
            full_index = next(
                (
                    index
                    for index, item in enumerate(full_effects)
                    if item is effect
                ),
                None,
            )
            following_full = None
            if full_index is not None:
                # Integer address/control bookkeeping may remain between a
                # source VMOV and the vector accumulate into which the cache
                # folds it.  Stop at the next effect that actually touches a
                # vector view; an intervening vector use is a semantic barrier.
                following_full = next(
                    (
                        candidate
                        for candidate in full_effects[full_index + 1:]
                        if any(
                            _vector_register_shape(str(name)) is not None
                            for name in (
                                *candidate.get("register_reads", ()),
                                *candidate.get("register_writes", ()),
                            )
                        )
                        or source_vector_names(candidate)
                    ),
                    None,
                )
            following_base = (
                normalize_mproj_fp_mnemonic(
                    str(following_full.get("mnemonic", ""))
                )[0]
                if following_full is not None
                else ""
            )
            following_vectors = (
                source_vector_names(following_full)
                if following_full is not None
                else []
            )
            if (
                source_condition is None
                and len(move_vectors) == 2
                and following_base in {"vmla", "vmls", "vnmla", "vnmls"}
                and following_vectors
                and following_vectors[0] == move_vectors[0]
                and cursor < len(cache_instructions)
                and cache_instructions[cursor].mnemonic.lower()
                in {"fneg", "fmul", "fnmul"}
            ):
                following_index = next(index for index, item in enumerate(full_effects) if item is following_full)
                if _folded_accumulator_input(full_effects, following_index, move_vectors[0], source_type) != move_vectors[1]:
                    raise MprojCacheError("MPROJ_VECTOR_MAPPING: folded move provenance differs")
                folded_accumulator_sources[id(following_full)] = move_vectors[1]
                written.add(move_vectors[0])
                continue

        match = None
        match_index = None
        folded_literal_output = None
        while cursor < len(cache_instructions):
            candidate = cache_instructions[cursor]
            candidate_index = cursor
            cursor += 1
            if accept_native_stack_transfer(candidate):
                continue
            if source_mnemonic == "vldr":
                folded_literal_output = _folded_vldr_literal_output(
                    unit=unit,
                    effect=effect,
                    instruction=candidate,
                    decoded=decoded,
                )
                if folded_literal_output is not None:
                    match = candidate
                    match_index = candidate_index
                    break
            if (source_mnemonic == "vcvt" and candidate.mnemonic.lower() == "fmov"
                    and cursor < len(cache_instructions)):
                following = cache_instructions[cursor]
                bridge_names = instruction_register_names(candidate)
                conversion_names = instruction_register_names(following)
                if (conversion_opcodes.get(source_type or "") in {"scvtf", "ucvtf"}
                        and following.mnemonic.lower() == conversion_opcodes[source_type]
                        and following.address == candidate.address + candidate.size
                        and len(bridge_names) == len(conversion_names) == 2
                        and bridge_names[0] == conversion_names[1]
                        and bridge_names[0].startswith("w")
                        and bridge_names[1].startswith("s")):
                    # The conversion's existing bridge proof binds this S input
                    # and checks its exact precision/provenance below.
                    continue
            if candidate.mnemonic.lower() in semantic_names[source_mnemonic]:
                match = candidate
                match_index = candidate_index
                break
            raise MprojCacheError(
                "MPROJ_VECTOR_MAPPING: unexplained intervening FP definition"
            )
        if match is None:
            if strict_scalar or source_mnemonic in {"vcvt", "vmov"}:
                raise MprojCacheError(
                    "MPROJ_VECTOR_MAPPING: FP instruction differs"
                )
            raise MprojCacheError("MPROJ_VECTOR_MAPPING: unsupported correspondence")
        if folded_literal_output is not None:
            guest, host_slice = folded_literal_output
            replace_projection(
                guest,
                host_slice,
                "folded literal output conflicts",
            )
            written.add(guest)
            continue
        source_names = source_vector_names(effect)
        cache_names = cache_vector_names(match)
        if source_mnemonic in {"vfma", "vfms", "vfnma", "vfnms"}:
            prefix = "d" if source_type == "f64" else "s"
            registers = instruction_register_names(match)
            if (len(source_names) != 3 or len(registers) != 4
                    or len(match.operands) != 4
                    or any(not name.startswith(prefix) for name in registers)
                    or any(getattr(op, "vector_index", -1) not in {-1, None}
                           for op in match.operands)
                    or source_names[0] not in effect.get("register_writes", ())
                    or any(name not in effect.get("register_reads", ()) for name in source_names)):
                raise MprojCacheError("MPROJ_VECTOR_MAPPING: fused operands or precision differ")
            width = 8 if prefix == "d" else 4
            # AArch64 has an explicit addend. Keep its identity and operand
            # order, including NaN priority, even when guest registers alias.
            for guest, host in zip(source_names, (registers[3], registers[1], registers[2]), strict=True):
                bind_input(guest, _CacheVectorSlice(int(host[1:]), host, 0, width),
                           "fused input provenance differs")
            replace_projection(source_names[0],
                               _CacheVectorSlice(int(registers[0][1:]), registers[0], 0, width),
                               "fused output conflicts")
            written.add(source_names[0])
            continue
        if source_mnemonic in {"vld1", "vst1"}:
            # Preserve the per-lane host allocation, but commit writes at this
            # instruction's source position instead of at mapper entry.
            reads = {str(name).lower() for name in effect.get("register_reads", ())}
            writes = {str(name).lower() for name in effect.get("register_writes", ())}
            for guest in source_names:
                host_slice = composite_mappings.get(guest)
                if host_slice is None:
                    raise MprojCacheError("MPROJ_VECTOR_MAPPING: structure lane is missing")
                if guest in reads:
                    bind_input(guest, host_slice, "structure input provenance differs")
            for guest in source_names:
                if guest in writes:
                    replace_projection(guest, composite_mappings[guest], "structure output conflicts")
            written.update(writes)
            continue
        if source_mnemonic == "vmov" and source_type == "32":
            lane_operands = tuple(
                operand
                for operand in match.operands
                if operand.type == capstone.CS_OP_REG
                and _host_vector_register(match.reg_name(operand.reg)) is not None
                and int(getattr(operand, "vector_index", -1)) >= 0
            )
            guest_reads = {
                str(item).lower() for item in effect.get("register_reads", ())
            }
            guest_writes = {
                str(item).lower() for item in effect.get("register_writes", ())
            }
            registers = instruction_register_names(match)
            written_gprs = tuple(
                name for name in guest_writes if _arm_gpr_index(name) is not None
            )
            if (
                match.mnemonic.lower() != "mov"
                or len(source_names) != 1
                or source_names[0] not in guest_reads
                or len(lane_operands) != 1
                or ".s[" not in match.op_str.lower()
                or len(registers) != 2
                or len(written_gprs) != 1
                or _aarch64_gpr_index(registers[0])
                != _arm_gpr_index(written_gprs[0])
            ):
                raise MprojCacheError(
                    "MPROJ_VECTOR_MAPPING: VMOV.32 lane shape is unsupported"
                )
            guest = source_names[0]
            packed = projection_mappings.get(guest)
            lane = lane_operands[0]
            lane_host = _host_vector_register(match.reg_name(lane.reg))
            lane_offset = int(lane.vector_index) * 4
            if (
                packed is None
                or lane_host is None
                or packed.host_register != lane_host[0]
                or lane_offset < packed.byte_offset
                or lane_offset + 4 > packed.byte_offset + packed.width
                or not projection_mappings.matches(guest, packed)
            ):
                raise MprojCacheError(
                    "MPROJ_VECTOR_MAPPING: VMOV.32 lane provenance is missing"
                )
            continue
        if source_mnemonic == "vcvt":
            if source_condition is not None:
                _validate_native_predicated_fp_sequence(
                    condition=source_condition,
                    first_offset=int(match.address),
                    end_offset=int(match.address) + int(match.size),
                    decoded=decoded,
                )
            expected_opcode = conversion_opcodes.get(source_type or "")
            widths = {
                "f32": 4,
                "s32": 4,
                "u32": 4,
                "f64": 8,
            }
            pieces = tuple((source_type or "").split("."))
            if (
                expected_opcode is None
                or match.mnemonic.lower() != expected_opcode
                or len(pieces) != 2
                or len(source_names) != 2
                or len(match.operands) != 2
                or source_names[0]
                not in {
                    str(item).lower()
                    for item in effect.get("register_writes", ())
                }
                or source_names[1]
                not in {
                    str(item).lower()
                    for item in effect.get("register_reads", ())
                }
                or any(
                    (_vector_register_shape(name) or (0, 0))[1]
                    != widths[piece]
                    for name, piece in zip(
                        source_names, pieces, strict=True
                    )
                )
            ):
                raise MprojCacheError(
                    "MPROJ_VECTOR_MAPPING: conversion precision or operands differ"
                )
            registers = instruction_register_names(match)
            if len(registers) != 2:
                raise MprojCacheError(
                    "MPROJ_VECTOR_MAPPING: conversion operands differ"
                )
            destination_slice = exact_host_slice(
                match, registers[0], widths[pieces[0]]
            )
            source_slice = exact_host_slice(
                match, registers[1], widths[pieces[1]]
            )
            if source_slice is None:
                prior = (
                    cache_instructions[match_index - 1]
                    if match_index is not None and match_index > 0
                    else None
                )
                prior_registers = (
                    instruction_register_names(prior)
                    if prior is not None
                    else ()
                )
                if (
                    prior is not None
                    and prior.mnemonic.lower() == "fmov"
                    and len(prior_registers) == 2
                    and prior_registers[0] == registers[1]
                ):
                    source_slice = exact_host_slice(
                        prior, prior_registers[1], widths[pieces[1]]
                    )
                elif source_names[1] not in written:
                    raise MprojCacheError(
                        "MPROJ_VECTOR_MAPPING: conversion input bridge is missing"
                    )
            if source_slice is not None:
                bind_input(
                    source_names[1],
                    source_slice,
                    "conversion input provenance differs",
                )
            if destination_slice is None:
                following_effect = (
                    source_effects[effect_index + 1]
                    if effect_index + 1 < len(source_effects)
                    else None
                )
                following_operands = tuple(
                    item
                    for item in (
                        following_effect.get("operands", ())
                        if following_effect is not None
                        else ()
                    )
                    if isinstance(item, Mapping)
                )
                following_base, following_condition, following_type = (
                    normalize_mproj_fp_mnemonic(
                        str(following_effect.get("mnemonic", ""))
                    )
                    if following_effect is not None
                    else ("", None, None)
                )
                folded_output_move = (
                    pieces[0] in {"s32", "u32"}
                    and registers[0].startswith("w")
                    and registers[0][1:].isdigit()
                    and following_base == "vmov"
                    and following_condition is None
                    and following_type is None
                    and len(following_operands) == 2
                    and following_operands[0].get("type") == "register"
                    and _vector_register_shape(
                        str(following_operands[0].get("name", ""))
                    )
                    is None
                    and _arm_gpr_index(
                        str(following_operands[0].get("name", ""))
                    )
                    == int(registers[0][1:])
                    and str(following_operands[1].get("name", "")).lower()
                    == source_names[0]
                )
                following = (
                    cache_instructions[match_index + 1]
                    if match_index is not None
                    and match_index + 1 < len(cache_instructions)
                    else None
                )
                following_registers = (
                    instruction_register_names(following)
                    if following is not None
                    else ()
                )
                if (
                    following is not None
                    and following.mnemonic.lower() == "fmov"
                    and len(following_registers) == 2
                    and following_registers[1] == registers[0]
                ):
                    destination_slice = exact_host_slice(
                        following,
                        following_registers[0],
                        widths[pieces[0]],
                    )
                    cursor = max(cursor, (match_index or 0) + 2)
                    if folded_output_move:
                        folded_source_effects.add(effect_index + 1)
                else:
                    if not folded_output_move:
                        raise MprojCacheError(
                            "MPROJ_VECTOR_MAPPING: conversion output bridge is missing"
                        )
                    folded_source_effects.add(effect_index + 1)
            if destination_slice is not None:
                replace_projection(
                    source_names[0],
                    destination_slice,
                    "conversion output conflicts",
                )
            written.update(
                str(item).lower()
                for item in effect.get("register_writes", ())
            )
            continue
        if source_mnemonic == "vdup":
            operands = tuple(
                item
                for item in effect.get("operands", ())
                if isinstance(item, Mapping)
            )
            reads = {
                str(item).lower()
                for item in effect.get("register_reads", ())
            }
            writes = {
                str(item).lower()
                for item in effect.get("register_writes", ())
            }
            registers = instruction_register_names(match)
            vector_operands = tuple(
                str(item.get("name", "")).lower()
                for item in operands
                if item.get("type") == "register"
                and _vector_register_shape(str(item.get("name", "")))
                is not None
            )
            gpr_operands = tuple(
                str(item.get("name", "")).lower()
                for item in operands
                if item.get("type") == "register"
                and _arm_gpr_index(str(item.get("name", ""))) is not None
            )
            width = (
                (_vector_register_shape(vector_operands[0]) or (0, 0))[1]
                if len(vector_operands) == 1
                else 0
            )
            destination_slice = (
                exact_host_slice(match, registers[0], width)
                if registers and width in {8, 16}
                else None
            )
            cache_gpr = (
                _aarch64_gpr_index(registers[1])
                if len(registers) == 2
                else None
            )
            if (
                source_type != "32"
                or match.mnemonic.lower() != "dup"
                or len(operands) != 2
                or len(vector_operands) != 1
                or len(gpr_operands) != 1
                or len(registers) != 2
                or destination_slice is None
                or vector_operands[0] not in writes
                or vector_operands[0] in reads
                or gpr_operands[0] not in reads
                or _arm_gpr_index(gpr_operands[0]) != cache_gpr
                or not re.search(
                    rf"\.{width // 4}s\b", match.op_str.lower()
                )
            ):
                raise MprojCacheError(
                    "MPROJ_VECTOR_MAPPING: VDUP.32 operands differ"
                )
            replace_projection(
                vector_operands[0],
                destination_slice,
                "VDUP.32 output conflicts",
            )
            written.update(writes)
            continue
        if source_mnemonic == "vmov":
            operands = tuple(
                item
                for item in effect.get("operands", ())
                if isinstance(item, Mapping)
            )
            reads = {
                str(item).lower()
                for item in effect.get("register_reads", ())
            }
            writes = {
                str(item).lower()
                for item in effect.get("register_writes", ())
            }
            registers = instruction_register_names(match)
            vector_operands = tuple(
                str(item.get("name", "")).lower()
                for item in operands
                if item.get("type") == "register"
                and _vector_register_shape(
                    str(item.get("name", ""))
                )
                is not None
            )
            if (
                source_type in {"f32", "f64"}
                and len(vector_operands) == 2
            ):
                width = 4 if source_type == "f32" else 8
                if any(
                    (_vector_register_shape(name) or (0, 0))[1] != width
                    for name in vector_operands
                ):
                    raise MprojCacheError(
                        "MPROJ_VECTOR_MAPPING: VMOV precision differs"
                    )
                if match.mnemonic.lower() == "fcsel":
                    from capstone import arm64_const as capstone_arm64

                    cache_condition = {
                        capstone_arm64.ARM64_CC_EQ: "eq",
                        capstone_arm64.ARM64_CC_NE: "ne",
                        capstone_arm64.ARM64_CC_HS: "cs",
                        capstone_arm64.ARM64_CC_LO: "cc",
                        capstone_arm64.ARM64_CC_MI: "mi",
                        capstone_arm64.ARM64_CC_PL: "pl",
                        capstone_arm64.ARM64_CC_HI: "hi",
                        capstone_arm64.ARM64_CC_LS: "ls",
                        capstone_arm64.ARM64_CC_GE: "ge",
                        capstone_arm64.ARM64_CC_LT: "lt",
                        capstone_arm64.ARM64_CC_GT: "gt",
                        capstone_arm64.ARM64_CC_LE: "le",
                    }.get(int(match.cc))
                    inverse = {
                        "eq": "ne",
                        "ne": "eq",
                        "cs": "cc",
                        "cc": "cs",
                        "mi": "pl",
                        "pl": "mi",
                        "hi": "ls",
                        "ls": "hi",
                        "ge": "lt",
                        "lt": "ge",
                        "gt": "le",
                        "le": "gt",
                    }
                    slices = tuple(
                        exact_host_slice(match, name, width)
                        for name in registers
                    )
                    if (
                        source_condition is None
                        or len(registers) != 3
                        or any(item is None for item in slices)
                        or registers[0] not in registers[1:]
                    ):
                        raise MprojCacheError(
                            "MPROJ_VECTOR_MAPPING: predicated VMOV select differs"
                        )
                    old_index = 1 if registers[1] == registers[0] else 2
                    value_index = 2 if old_index == 1 else 1
                    expected_condition = (
                        inverse.get(source_condition)
                        if old_index == 1
                        else source_condition
                    )
                    if cache_condition != expected_condition:
                        raise MprojCacheError(
                            "MPROJ_VECTOR_MAPPING: predicated VMOV condition differs"
                        )
                    destination_slice = slices[0]
                    old_slice = slices[old_index]
                    value_slice = slices[value_index]
                    assert destination_slice is not None
                    assert old_slice is not None
                    assert value_slice is not None
                    bind_input(
                        vector_operands[0],
                        old_slice,
                        "predicated VMOV destination provenance differs",
                    )
                    bind_input(
                        vector_operands[1],
                        value_slice,
                        "predicated VMOV source provenance differs",
                    )
                    replace_projection(
                        vector_operands[0],
                        destination_slice,
                        "predicated VMOV output conflicts",
                    )
                else:
                    if (
                        match.mnemonic.lower() != "fmov"
                        or len(registers) != 2
                    ):
                        raise MprojCacheError(
                            "MPROJ_VECTOR_MAPPING: register VMOV differs"
                        )
                    destination_slice = exact_host_slice(
                        match, registers[0], width
                    )
                    source_slice = exact_host_slice(
                        match, registers[1], width
                    )
                    if destination_slice is None or source_slice is None:
                        raise MprojCacheError(
                            "MPROJ_VECTOR_MAPPING: VMOV precision differs"
                        )
                    bind_input(
                        vector_operands[1],
                        source_slice,
                        "VMOV source provenance differs",
                    )
                    replace_projection(
                        vector_operands[0],
                        destination_slice,
                        "VMOV output conflicts",
                    )
            elif (
                source_type in {"f32", "f64", "i32"}
                and len(vector_operands) == 1
            ):
                width = (
                    _vector_register_shape(vector_operands[0]) or (0, 0)
                )[1]
                expected = "movi" if source_type == "i32" else "fmov"
                destination_slice = (
                    exact_host_slice(match, registers[0], width)
                    if registers
                    else None
                )
                if (
                    match.mnemonic.lower() != expected
                    or len(registers) != 1
                    or destination_slice is None
                    or vector_operands[0] not in writes
                    or vector_operands[0] in reads
                ):
                    raise MprojCacheError(
                        "MPROJ_VECTOR_MAPPING: immediate VMOV differs"
                    )
                replace_projection(
                    vector_operands[0],
                    destination_slice,
                    "immediate VMOV output conflicts",
                )
            elif (
                source_type is None
                and len(operands) == 2
                and len(vector_operands) == 1
            ):
                vector = vector_operands[0]
                width = (_vector_register_shape(vector) or (0, 0))[1]
                if (
                    match.mnemonic.lower() not in {"fmov", "mov"}
                    or len(registers) != 2
                    or width != 4
                ):
                    raise MprojCacheError(
                        "MPROJ_VECTOR_MAPPING: scalar/GPR VMOV differs"
                    )
                if vector in writes:
                    destination_slice = exact_host_slice(
                        match, registers[0], 4
                    )
                    if (
                        destination_slice is None
                        or _host_vector_register(registers[1]) is not None
                        or match.mnemonic.lower() not in {"fmov", "mov"}
                        or _arm_gpr_index(
                            str(operands[1].get("name", ""))
                        )
                        != _aarch64_gpr_index(registers[1])
                    ):
                        raise MprojCacheError(
                            "MPROJ_VECTOR_MAPPING: GPR-to-scalar VMOV differs"
                        )
                    replace_projection(
                        vector, destination_slice, "VMOV output conflicts"
                    )
                elif vector in reads:
                    source_slice = exact_host_slice(
                        match, registers[1], 4
                    )
                    if (
                        source_slice is None
                        or _host_vector_register(registers[0]) is not None
                        or match.mnemonic.lower() not in {"fmov", "mov"}
                        or _arm_gpr_index(
                            str(operands[0].get("name", ""))
                        )
                        != _aarch64_gpr_index(registers[0])
                    ):
                        raise MprojCacheError(
                            "MPROJ_VECTOR_MAPPING: scalar-to-GPR VMOV differs"
                        )
                    bind_input(
                        vector,
                        source_slice,
                        "VMOV source provenance differs",
                    )
                else:
                    raise MprojCacheError(
                        "MPROJ_VECTOR_MAPPING: scalar/GPR VMOV effects differ"
                    )
            elif (
                source_type is None
                and len(operands) == 3
                and len(vector_operands) == 1
            ):
                vector = vector_operands[0]
                if (_vector_register_shape(vector) or (0, 0))[1] != 8:
                    raise MprojCacheError(
                        "MPROJ_VECTOR_MAPPING: split VMOV precision differs"
                    )
                if vector in writes:
                    destination_slice = (
                        exact_host_slice(match, registers[0], 8)
                        if registers
                        else None
                    )
                    if (
                        match.mnemonic.lower() != "fmov"
                        or len(registers) != 2
                        or destination_slice is None
                        or not _cache_joined_gpr_pair_matches(
                            decoded=decoded,
                            cache_start=unit.cache_start,
                            before_offset=int(match.address),
                            joined_register=registers[1],
                            low_guest=str(operands[1].get("name", "")),
                            high_guest=str(operands[2].get("name", "")),
                        )
                    ):
                        raise MprojCacheError(
                            "MPROJ_VECTOR_MAPPING: joined 64-bit VMOV differs"
                        )
                    replace_projection(
                        vector, destination_slice, "VMOV output conflicts"
                    )
                elif vector in reads:
                    following = (
                        cache_instructions[match_index + 1]
                        if match_index is not None
                        and match_index + 1 < len(cache_instructions)
                        else None
                    )
                    following_registers = (
                        instruction_register_names(following)
                        if following is not None
                        else ()
                    )
                    low_slice = (
                        exact_host_slice(match, registers[1], 4)
                        if len(registers) == 2
                        else None
                    )
                    high_host = (
                        _host_vector_register(following_registers[1])
                        if len(following_registers) == 2
                        else None
                    )
                    if (
                        match.mnemonic.lower() != "fmov"
                        or following is None
                        or following.mnemonic.lower() != "mov"
                        or low_slice is None
                        or high_host is None
                        or high_host[0] != low_slice.host_register
                        or ".s[1]" not in following.op_str.lower()
                        or _aarch64_gpr_index(registers[0])
                        != _arm_gpr_index(str(operands[0].get("name", "")))
                        or _aarch64_gpr_index(following_registers[0])
                        != _arm_gpr_index(str(operands[1].get("name", "")))
                    ):
                        raise MprojCacheError(
                            "MPROJ_VECTOR_MAPPING: split 64-bit VMOV differs"
                        )
                    bind_input(
                        vector,
                        _CacheVectorSlice(
                            low_slice.host_register,
                            f"d{low_slice.host_register}",
                            0,
                            8,
                        ),
                        "split VMOV source provenance differs",
                    )
                    cursor = max(cursor, (match_index or 0) + 2)
                else:
                    raise MprojCacheError(
                        "MPROJ_VECTOR_MAPPING: split VMOV effects differ"
                    )
            else:
                raise MprojCacheError(
                    "MPROJ_VECTOR_MAPPING: VMOV operand shape is unsupported"
                )
            written.update(writes)
            continue
        if len(source_names) != len(cache_names):
            if strict_scalar:
                raise MprojCacheError(
                    "MPROJ_VECTOR_MAPPING: scalar FP operand count differs"
                )
            raise MprojCacheError("MPROJ_VECTOR_MAPPING: unsupported correspondence")
        expected_width = (
            4 if source_type == "f32" else 8 if source_type == "f64" else None
        )
        if strict_scalar and (
            expected_width is None
            or any(
                (_vector_register_shape(guest) or (0, 0))[1] != expected_width
                for guest in source_names
            )
        ):
            raise MprojCacheError(
                "MPROJ_VECTOR_MAPPING: scalar FP precision differs"
            )
        reads = {str(item).lower() for item in effect.get("register_reads", ())}
        writes = {
            str(item).lower() for item in effect.get("register_writes", ())
        }
        outputs: list[tuple[str, _CacheVectorSlice]] = []
        for operand_index, (guest, host) in enumerate(
            zip(source_names, cache_names, strict=True)
        ):
            guest_shape = _vector_register_shape(guest)
            host_shape = _host_vector_register(host)
            if (
                guest_shape is None
                or host_shape is None
                or guest_shape[1] != host_shape[1]
            ):
                if strict_scalar:
                    raise MprojCacheError(
                        "MPROJ_VECTOR_MAPPING: scalar FP precision differs"
                    )
                raise MprojCacheError("MPROJ_VECTOR_MAPPING: unsupported correspondence")
            host_slice = _CacheVectorSlice(
                host_register=host_shape[0],
                host_name=host,
                byte_offset=0,
                width=guest_shape[1],
            )
            if guest in writes and operand_index == 0:
                if source_condition is not None and source_mnemonic == "vldr":
                    bind_input(guest, host_slice, "predicated load destination provenance differs")
                outputs.append((guest, host_slice))
            if guest in reads and (guest not in writes or operand_index > 0):
                bind_input(guest, host_slice, "scalar FP input provenance differs")
        for guest, host_slice in outputs:
            replace_projection(guest, host_slice, "scalar FP output conflicts")
        written.update(
            str(item).lower() for item in effect.get("register_writes", ())
        )

    while cursor < len(cache_instructions):
        candidate = cache_instructions[cursor]
        cursor += 1
        if accept_native_stack_transfer(candidate):
            continue
        raise MprojCacheError(
            "MPROJ_VECTOR_MAPPING: unexplained trailing FP definition"
        )

    host_values = _merge_vector_live_values(live_mappings, vector_image)
    for host_index, (value, mask) in host_values.items():
        if engine is None:
            continue
        register = getattr(arm64_const, f"UC_ARM64_REG_Q{host_index}")
        current = int(engine.reg_read(register))
        engine.reg_write(register, (current & ~mask) | value)
    return projection_mappings

def _match_cache_expanded_accumulate(
    effect: Mapping[str, Any], instructions: tuple[Any, ...],
) -> tuple[
    int, tuple[tuple[str, _CacheVectorSlice], ...], tuple[str, _CacheVectorSlice],
]:
    """Match the next complete, nonfused scalar accumulate in execution order."""
    import capstone

    base, condition, precision = normalize_mproj_fp_mnemonic(
        str(effect.get("mnemonic", ""))
    )
    width = {"f32": 4, "f64": 8}.get(precision)
    operands = tuple(effect.get("operands", ()))
    source = tuple(str(item.get("name", "")).lower() for item in operands)
    if (
        condition is not None or width is None or len(source) != 3
        or any(item.get("type") != "register" for item in operands)
        or any((_vector_register_shape(name) or (0, 0))[1] != width for name in source)
    ):
        raise MprojCacheError("MPROJ_VECTOR_MAPPING: expanded accumulate operands differ")
    negative = base in {"vnmla", "vnmls"}
    count = 3 if negative else 2
    sequence = instructions[:count]
    names = tuple(
        tuple(instruction.reg_name(operand.reg).lower()
              for operand in instruction.operands if operand.type == capstone.CS_OP_REG)
        for instruction in sequence
    )
    prefix = "d" if width == 8 else "s"
    if (
        len(sequence) != count
        or any(right.address != left.address + left.size
               for left, right in zip(sequence, sequence[1:]))
        or any(len(registers) != (2 if negative and index == 0 else 3)
               or len(instruction.operands) != len(registers)
               for index, (instruction, registers) in enumerate(zip(sequence, names)))
        or any(not name.startswith(prefix) or _host_vector_register(name) is None
               for registers in names for name in registers)
    ):
        raise MprojCacheError("MPROJ_VECTOR_MAPPING: expanded accumulate sequence differs")
    multiply, accumulate = sequence[-2:]
    mul_names, add_names = names[-2:]
    destination_host = names[0][1] if negative else add_names[1]
    if (
        multiply.mnemonic.lower() != ("fnmul" if base in {"vmls", "vnmla"} else "fmul")
        or accumulate.mnemonic.lower() != "fadd"
        or add_names[2] != mul_names[0] or mul_names[0] == add_names[1]
        or (negative and (
            sequence[0].mnemonic.lower() != "fneg"
            or names[0][0] != add_names[1]
            or names[0][0] in mul_names[1:]
        ))
    ):
        raise MprojCacheError("MPROJ_VECTOR_MAPPING: expanded accumulate sequence differs")

    def host_slice(name: str) -> _CacheVectorSlice:
        shape = _host_vector_register(name)
        assert shape is not None
        return _CacheVectorSlice(shape[0], name, 0, width)

    return (
        count,
        tuple((guest, host_slice(host)) for guest, host in zip(
            source, (destination_host, *mul_names[1:]), strict=True,
        )),
        (source[0], host_slice(add_names[0])),
    )

def _materialize_composite_cache_vector_live_ins(
    *,
    engine: Any,
    source_effects: tuple[Mapping[str, Any], ...],
    cache_instructions: tuple[Any, ...],
    vector_image: bytes,
) -> dict[str, _CacheVectorSlice]:
    """Seed structure transfers and in-place scalar multiply live values."""

    import capstone
    from unicorn import arm64_const
    def vector_names(instruction: Any) -> tuple[str, ...]:
        return tuple(
            instruction.reg_name(operand.reg).lower()
            for operand in instruction.operands
            if operand.type == capstone.CS_OP_REG
            and _host_vector_register(instruction.reg_name(operand.reg)) is not None
        )

    mappings: dict[str, _CacheVectorSlice] = {}
    entry_mappings: list[tuple[str, _CacheVectorSlice]] = []

    def bind(guest: str, host: str, *, byte_offset: int = 0, live: bool = True) -> bool:
        guest = guest.lower()
        host = host.lower()
        guest_shape = _vector_register_shape(guest)
        host_shape = _host_vector_register(host)
        if guest_shape is None or host_shape is None:
            return False
        width = guest_shape[1]
        if byte_offset < 0 or byte_offset + width > host_shape[1]:
            return False
        host_slice = _CacheVectorSlice(host_shape[0], host, byte_offset, width)
        if not _cache_vector_mapping_is_compatible(
            mappings, guest, host_slice
        ):
            return False
        mappings[guest] = host_slice
        if live:
            entry_mappings.append((guest, host_slice))
        return True

    structure_effects = tuple(
        effect
        for effect in source_effects
        if normalize_mproj_fp_mnemonic(
            str(effect.get("mnemonic", "")).lower()
        )[0]
        in {"vld1", "vst1"}
    )
    structure_instructions = tuple(
        instruction
        for instruction in cache_instructions
        if instruction.mnemonic.lower() in {"ld1", "st1"}
    )
    if structure_effects:
        if len(structure_effects) != len(structure_instructions):
            raise MprojCacheError(
                "MPROJ_VECTOR_MAPPING: structure instruction count differs"
            )
        for effect, instruction in zip(
            structure_effects, structure_instructions, strict=True
        ):
            source = tuple(
                str(operand.get("name", "")).lower()
                for operand in effect.get("operands", ())
                if isinstance(operand, Mapping)
                and _vector_register_shape(str(operand.get("name", "")))
                is not None
            )
            cache = vector_names(instruction)
            if len(cache) != 1 or not source:
                raise MprojCacheError(
                    "MPROJ_VECTOR_MAPPING: structure register view is unsupported"
                )
            byte_offset = 0
            for guest in source:
                shape = _vector_register_shape(guest)
                if (
                    shape is None
                    or not bind(
                        guest, cache[0], byte_offset=byte_offset,
                        live=instruction.mnemonic.lower() == "st1",
                    )
                ):
                    raise MprojCacheError(
                        "MPROJ_VECTOR_MAPPING: structure slices overlap or exceed view"
                    )
                byte_offset += shape[1]
            host_shape = _host_vector_register(cache[0])
            if host_shape is None or byte_offset > host_shape[1]:
                raise MprojCacheError(
                    "MPROJ_VECTOR_MAPPING: structure register list exceeds view"
                )

    source_multiplies = tuple(
        effect
        for effect in source_effects
        if str(effect.get("mnemonic", "")).lower().startswith("vmul.")
    )
    cache_multiplies = tuple(
        instruction
        for instruction in cache_instructions
        if instruction.mnemonic.lower() == "fmul"
        and len(vector_names(instruction)) == 3
        and vector_names(instruction)[0] == vector_names(instruction)[1]
    )
    if source_multiplies and len(source_multiplies) == len(cache_multiplies):
        for effect, instruction in zip(
            source_multiplies, cache_multiplies, strict=True
        ):
            source = tuple(
                str(operand.get("name", "")).lower()
                for operand in effect.get("operands", ())
                if isinstance(operand, Mapping)
                and _vector_register_shape(str(operand.get("name", "")))
                is not None
            )
            cache = vector_names(instruction)
            if (
                len(source) != 3
                or source[0] != source[1]
                or not all(bind(guest, host) for guest, host in zip(source, cache))
            ):
                return {}

    if not mappings:
        return {}
    if engine is None:
        _merge_vector_live_values(entry_mappings, vector_image)
        return dict(mappings)
    native_sp = int(engine.reg_read(arm64_const.UC_ARM64_REG_SP))
    live_mappings = tuple(entry_mappings)
    host_values = _merge_vector_live_values(live_mappings, vector_image)
    for guest, host_slice in live_mappings:
        guest_offset, guest_width = _vector_register_shape(guest) or (0, 0)
        value_bytes = vector_image[guest_offset:guest_offset + guest_width]
        for instruction in cache_instructions:
            operands = tuple(instruction.operands)
            if (
                instruction.mnemonic.lower() != "ldr"
                or len(operands) < 2
                or operands[0].type != capstone.CS_OP_REG
                or instruction.reg_name(operands[0].reg).lower()
                != host_slice.host_name
                or operands[1].type != capstone.CS_OP_MEM
                or instruction.reg_name(operands[1].mem.base).lower() != "sp"
            ):
                continue
            engine.mem_write(native_sp + int(operands[1].mem.disp), value_bytes)
    for host_index, (value, mask) in host_values.items():
        register = getattr(arm64_const, f"UC_ARM64_REG_Q{host_index}")
        current = int(engine.reg_read(register))
        engine.reg_write(register, (current & ~mask) | value)

    return dict(mappings)

def _vector_register_shape(name: str) -> tuple[int, int] | None:
    """Return canonical guest byte offset and width for S/D/Q registers."""

    normalized = str(name).lower()
    if len(normalized) < 2 or normalized[0] not in {"s", "d", "q"}:
        return None
    if not normalized[1:].isdigit():
        return None
    index = int(normalized[1:])
    prefix = normalized[0]
    limits = {"s": 32, "d": 32, "q": 16}
    if index >= limits[prefix]:
        return None
    width = {"s": 4, "d": 8, "q": 16}[prefix]
    offset = index * width
    if offset < 0 or offset + width > 256:
        return None
    return offset, width

def _decoded_memory_effective_address(
    engine: Any, instruction: Any, *, architecture: str
) -> int:
    import capstone

    operands = [
        item for item in instruction.operands if item.type == capstone.CS_OP_MEM
    ]
    if len(operands) != 1:
        raise MprojCacheError(
            "MPROJ_FAULT_SCENARIO_ADDRESS: expected one memory operand"
        )
    memory = operands[0].mem
    value = int(memory.disp)
    if memory.base:
        value += _read_named_unicorn_register(
            engine, instruction.reg_name(memory.base), architecture=architecture
        )
    if memory.index:
        index = _read_named_unicorn_register(
            engine, instruction.reg_name(memory.index), architecture=architecture
        )
        if architecture == "aarch64":
            index = _apply_arm64_index_extension(
                index, int(getattr(operands[0], "ext", 0))
            )
        shift = getattr(operands[0], "shift", None)
        if shift is not None and int(getattr(shift, "value", 0)):
            index <<= int(shift.value)
        index *= int(getattr(memory, "scale", 1) or 1)
        value += -index if bool(getattr(operands[0], "subtracted", False)) else index
    mask = 0xFFFF_FFFF if architecture == "arm32" else 0xFFFF_FFFF_FFFF_FFFF
    return value & mask

def _apply_arm64_index_extension(value: int, extension: int) -> int:
    """Apply an AArch64 register-offset extension before its optional shift."""

    from capstone import arm64_const

    widths = {
        arm64_const.ARM64_EXT_UXTB: (8, False),
        arm64_const.ARM64_EXT_UXTH: (16, False),
        arm64_const.ARM64_EXT_UXTW: (32, False),
        arm64_const.ARM64_EXT_UXTX: (64, False),
        arm64_const.ARM64_EXT_SXTB: (8, True),
        arm64_const.ARM64_EXT_SXTH: (16, True),
        arm64_const.ARM64_EXT_SXTW: (32, True),
        arm64_const.ARM64_EXT_SXTX: (64, True),
    }
    spec = widths.get(extension)
    if spec is None:
        return value
    width, signed = spec
    masked = value & ((1 << width) - 1)
    if signed and masked & (1 << (width - 1)):
        masked -= 1 << width
    return masked

def _read_named_unicorn_register(
    engine: Any, name: str, *, architecture: str
) -> int:
    normalized = name.upper()
    if architecture == "aarch64":
        from unicorn import arm64_const

        aliases = {"FP": "X29", "LR": "X30", "WSP": "SP"}
        normalized = aliases.get(normalized, normalized)
        register = getattr(arm64_const, f"UC_ARM64_REG_{normalized}", None)
    else:
        from unicorn import arm_const

        aliases = {"SB": "R9", "SL": "R10", "FP": "R11", "IP": "R12"}
        normalized = aliases.get(normalized, normalized)
        register = getattr(arm_const, f"UC_ARM_REG_{normalized}", None)
    if register is None:
        raise MprojCacheError(
            "MPROJ_FAULT_SCENARIO_ADDRESS: unsupported address register"
        )
    return int(engine.reg_read(register))

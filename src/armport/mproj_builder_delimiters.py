"""Boundary coalescing helpers for Mproj verification-unit construction."""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from typing import Any

from .io import stable_digest
from .mproj_block_anchors import MprojBlockAnchor
from .mproj_bridge import MprojCacheError
from .mproj_cfg_graph import _predicated_effect_condition
from .mproj_dispatcher import MprojDispatchKey
from .mproj_fragment_ir import _decode_a64_semantics
from .mproj_memory_events import _cache_memory_events, _source_memory_events
from .mproj_runtime_contracts import MprojExitContract
from .mproj_verification_ir import MprojSourceInstruction


@dataclass(frozen=True, slots=True)
class _MprojInternalPredicateJoin:
    """Identity-bound unit end that must never be used as an entry."""

    key: MprojDispatchKey
    cache_code_offset: int
    guard_instruction_offset: int
    contract_id: str

    @classmethod
    def create(
        cls,
        *,
        key: MprojDispatchKey,
        cache_code_offset: int,
        guard_instruction_offset: int,
    ) -> "_MprojInternalPredicateJoin":
        if (
            cache_code_offset <= guard_instruction_offset
            or cache_code_offset % 4
            or guard_instruction_offset % 4
        ):
            raise MprojCacheError(
                "MPROJ_UNIT_BUILD_INTERNAL_PREDICATE_JOIN: invalid boundary"
            )
        body = {
            "method": "inverse_guard_target_source_boundary_v2",
            "boundary_scope": "end_only",
            "key": key.as_record(),
            "cache_code_offset": cache_code_offset,
            "guard_instruction_offset": guard_instruction_offset,
        }
        return cls(
            key=key,
            cache_code_offset=cache_code_offset,
            guard_instruction_offset=guard_instruction_offset,
            contract_id=stable_digest(body),
        )

    def as_record(self) -> dict[str, Any]:
        body = {
            "method": "inverse_guard_target_source_boundary_v2",
            "boundary_scope": "end_only",
            "key": self.key.as_record(),
            "cache_code_offset": self.cache_code_offset,
            "guard_instruction_offset": self.guard_instruction_offset,
        }
        return {**body, "contract_id": self.contract_id}


def _metadata_unit_delimiters(
    *,
    fragment_start: int,
    entry_key: MprojDispatchKey,
    exact_anchors: Mapping[int, MprojBlockAnchor],
) -> tuple[tuple[int, MprojDispatchKey, MprojBlockAnchor | None], ...]:
    """Keep the first native boundary for each consecutive guest key.

    Mproj emits one fault-point record per lowered native memory event.  An
    ARM LDM/STM can therefore have several consecutive anchors with the same
    guest key.  Treating every record as a unit delimiter truncates the cache
    interval after its first native load/store.  The first anchor is the exact
    entry for that guest instruction; later same-key anchors stay available to
    per-event fault metadata pairing inside the resulting interval.

    Equality includes ISA state and binding identity.  A same-PC anchor with a
    different state or binding is never collapsed.
    """

    delimiters: list[tuple[int, MprojDispatchKey, MprojBlockAnchor | None]] = [
        (fragment_start, entry_key, None)
    ]
    previous_key = entry_key
    for offset, anchor in sorted(exact_anchors.items()):
        if anchor.key == previous_key:
            continue
        delimiters.append((offset, anchor.key, anchor))
        previous_key = anchor.key
    return tuple(delimiters)


def _coalesce_native_predicate_guard_delimiters(
    *,
    delimiters: tuple[tuple[int, MprojDispatchKey, Any], ...],
    fragment_code: bytes,
    fragment_start: int,
    source_instructions: tuple[MprojSourceInstruction, ...],
    instruction_effects: Mapping[
        tuple[int, str, int], Mapping[str, Any]
    ],
    exit_contracts: tuple[MprojExitContract, ...],
) -> tuple[
    tuple[tuple[int, MprojDispatchKey, Any], ...],
    dict[int, dict[str, Any]],
]:
    """Keep one inverse native guard and its complete lowering together.

    Fault metadata anchors individual native memory instructions. A single
    ARM predicate can guard several consecutive source memory instructions,
    while the next exact anchor can follow an unconditional flag/register
    completion suffix. Split at the next guard (or anchor), never inside the
    guarded memory group. Unsupported predicates, joins, suffix effects, and
    cache memory/control remain unchanged and are rejected by admission.
    """

    import capstone

    if len(delimiters) < 2:
        return delimiters, {}
    decoder = capstone.Cs(
        capstone.CS_ARCH_ARM64, capstone.CS_MODE_LITTLE_ENDIAN
    )
    decoder.detail = True
    decoded = {
        int(item.address): item
        for item in decoder.disasm(fragment_code, fragment_start)
    }
    source_by_key = {
        (item.guest_pc, item.isa_state): (
            item,
            instruction_effects.get(item.identity),
        )
        for item in source_instructions
    }
    inverse = {
        "eq": "ne", "ne": "eq", "cs": "cc", "cc": "cs",
        "mi": "pl", "pl": "mi", "vs": "vc", "vc": "vs",
        "hi": "ls", "ls": "hi", "ge": "lt", "lt": "ge",
        "gt": "le", "le": "gt",
    }

    def source_memory_condition(
        key: MprojDispatchKey,
    ) -> tuple[MprojSourceInstruction, str] | None:
        pair = source_by_key.get((key.guest_pc, key.isa_state))
        if pair is None or pair[1] is None:
            return None
        events = _source_memory_events(pair[1])
        conditions = {str(item.get("source_condition", "al")) for item in events}
        if not events or len(conditions) != 1 or "al" in conditions:
            return None
        return pair[0], next(iter(conditions))

    def inverse_guard_before(
        offset: int, key: MprojDispatchKey,
    ) -> Any | None:
        source = source_memory_condition(key)
        guard = decoded.get(offset - 4)
        if (
            source is None
            or guard is None
            or guard.mnemonic.lower() not in {
                "b.eq", "b.ne", "b.cs", "b.hs", "b.cc", "b.lo",
                "b.mi", "b.pl", "b.vs", "b.vc", "b.hi", "b.ls",
                "b.ge", "b.lt", "b.gt", "b.le",
            }
            or len(guard.operands) != 1
            or guard.operands[0].type != capstone.CS_OP_IMM
        ):
            return None
        branch_condition = guard.mnemonic.lower().removeprefix("b.")
        branch_condition = {"hs": "cs", "lo": "cc"}.get(
            branch_condition, branch_condition
        )
        return (
            guard
            if inverse.get(source[1]) == branch_condition
            and int(guard.operands[0].imm) > offset
            else None
        )

    def suffix_is_proved(
        *,
        start_key: MprojDispatchKey,
        guarded_source_end: int,
        end_key: MprojDispatchKey,
        condition: str,
        guarded_cache_start: int,
        join_offset: int,
        unit_end: int,
    ) -> tuple[bool, tuple[MprojSourceInstruction, ...]]:
        interval = tuple(
            item
            for item in source_instructions
            if item.isa_state is start_key.isa_state
            and start_key.guest_pc <= item.guest_pc < end_key.guest_pc
        )
        tail_instructions = tuple(
            item for item in interval if item.guest_pc >= guarded_source_end
        )
        tail_effects = tuple(
            instruction_effects.get(item.identity)
            for item in tail_instructions
        )
        if any(item is None for item in tail_effects):
            return False, interval
        seen_unconditional = False
        guarded_tail = []
        unconditional_tail = []
        for effect in tail_effects:
            assert effect is not None
            predicate = _predicated_effect_condition(
                str(effect.get("mnemonic", ""))
            )
            if (
                _source_memory_events(effect)
                or effect.get("control_flow")
                or predicate not in {None, condition}
                or seen_unconditional and predicate is not None
            ):
                return False, interval
            if predicate == condition:
                guarded_tail.append(effect)
            else:
                seen_unconditional = True
                unconditional_tail.append(effect)

        def neutral_cache_slice(start: int, end: int) -> bool:
            if start > end:
                return False
            if start == end:
                return True
            semantics = _decode_a64_semantics(
                fragment_code[
                    start - fragment_start:end - fragment_start
                ],
                start=start,
                code_targets={},
            )
            memory = semantics["memory"]
            return bool(
                semantics["fully_decoded"]
                and not semantics["control_flow"]
                and not semantics["traps"]
                and not any(
                    int(memory[name]) for name in ("read", "write", "unknown")
                )
            )

        guarded_cache = guarded_cache_start < join_offset
        unconditional_cache = join_offset < unit_end
        return (
            bool(
                neutral_cache_slice(guarded_cache_start, join_offset)
                and neutral_cache_slice(join_offset, unit_end)
                and bool(guarded_tail) == guarded_cache
                and bool(unconditional_tail) == unconditional_cache
            ),
            interval,
        )

    result = [delimiters[0]]
    proofs: dict[int, dict[str, Any]] = {}
    position = 1
    while position < len(delimiters):
        access_offset, start_key, start_anchor = delimiters[position]
        source = source_memory_condition(start_key)
        access_instruction = decoded.get(access_offset)
        guard = inverse_guard_before(access_offset, start_key)
        if (
            source is None
            or access_instruction is None
            or not _cache_memory_events(access_instruction)
            or guard is None
            or int(guard.address) < result[-1][0]
        ):
            if result[-1] != delimiters[position]:
                result.append(delimiters[position])
            position += 1
            continue
        source_instruction, condition = source
        target = int(guard.operands[0].imm)
        if target <= access_offset:
            if result[-1] != delimiters[position]:
                result.append(delimiters[position])
            position += 1
            continue

        group_end = position
        last_source = source_instruction
        while group_end < len(delimiters):
            offset, key, _ = delimiters[group_end]
            candidate = source_memory_condition(key)
            native = decoded.get(offset)
            if (
                offset >= target
                or candidate is None
                or candidate[1] != condition
                or native is None
                or not _cache_memory_events(native)
            ):
                break
            last_source = candidate[0]
            group_end += 1
        guarded_source_end = last_source.guest_pc + last_source.size
        endpoint: tuple[int, MprojDispatchKey, Any] | None = None
        endpoint_is_delimiter = False
        endpoint_starts_guard = False
        interval: tuple[MprojSourceInstruction, ...] = ()
        if group_end < len(delimiters):
            candidate = delimiters[group_end]
            candidate_guard = inverse_guard_before(candidate[0], candidate[1])
            endpoint_offset = (
                int(candidate_guard.address)
                if candidate_guard is not None
                else candidate[0]
            )
            suffix_ok, interval = suffix_is_proved(
                start_key=start_key,
                guarded_source_end=guarded_source_end,
                end_key=candidate[1],
                condition=condition,
                guarded_cache_start=(
                    int(decoded[delimiters[group_end - 1][0]].address)
                    + int(decoded[delimiters[group_end - 1][0]].size)
                ),
                join_offset=target,
                unit_end=endpoint_offset,
            )
            if suffix_ok:
                endpoint = (endpoint_offset, candidate[1], candidate[2])
                endpoint_is_delimiter = True
                endpoint_starts_guard = candidate_guard is not None
        else:
            contract = next(
                (
                    item
                    for item in exit_contracts
                    if item.target_code_offset == target
                    and item.key.guest_pc == guarded_source_end
                    and item.key.isa_state is start_key.isa_state
                    and item.key.bindings_index == start_key.bindings_index
                ),
                None,
            )
            if contract is not None:
                endpoint = (target, contract.key, contract)
                interval = tuple(
                    item
                    for item in source_instructions
                    if item.isa_state is start_key.isa_state
                    and start_key.guest_pc <= item.guest_pc < contract.key.guest_pc
                )
        last_native = decoded[delimiters[group_end - 1][0]]
        next_source = source_by_key.get(
            (guarded_source_end, start_key.isa_state)
        )
        next_effect = next_source[1] if next_source is not None else None
        next_predicate = (
            _predicated_effect_condition(
                str(next_effect.get("mnemonic", "")).lower()
            )
            if next_effect is not None
            else None
        )
        if (
            endpoint is None
            and (
                group_end == len(delimiters)
                or next_effect is not None and next_predicate is None
            )
            and target == int(last_native.address) + int(last_native.size)
            and (guarded_source_end, start_key.isa_state) in source_by_key
        ):
            join_key = MprojDispatchKey(
                guest_pc=guarded_source_end,
                isa_state=start_key.isa_state,
                bindings_index=start_key.bindings_index,
            )
            join = _MprojInternalPredicateJoin.create(
                key=join_key,
                cache_code_offset=target,
                guard_instruction_offset=int(guard.address),
            )
            endpoint = (target, join_key, join)
            interval = tuple(
                item
                for item in source_instructions
                if item.isa_state is start_key.isa_state
                and start_key.guest_pc <= item.guest_pc < guarded_source_end
            )
        group_keys = {
            delimiters[index][1].guest_pc
            for index in range(position, group_end)
        }
        interval_memory_keys = {
            item.guest_pc
            for item in interval
            if (
                effect := instruction_effects.get(item.identity)
            ) is not None
            and _source_memory_events(effect)
        }
        if (
            endpoint is None
            or target < int(decoded[delimiters[group_end - 1][0]].address)
            + int(decoded[delimiters[group_end - 1][0]].size)
            or interval_memory_keys != group_keys
        ):
            if result[-1] != delimiters[position]:
                result.append(delimiters[position])
            position += 1
            continue
        guard_offset = int(guard.address)
        start = (guard_offset, start_key, start_anchor)
        if result[-1][0] != guard_offset:
            result.append(start)
        elif result[-1] != start:
            if result[-1] != delimiters[position]:
                result.append(delimiters[position])
            position += 1
            continue
        if result[-1] != endpoint:
            result.append(endpoint)
        proofs[guard_offset] = {
            "method": "immediate_inverse_guard_complete_memory_group_join_v2",
            "anchor_cache_offset": access_offset,
            "guard_instruction_offset": guard_offset,
            "target_code_offset": target,
            "unit_exit_offset": endpoint[0],
            "source_condition": condition,
            "source_instruction_count": len(interval),
            "guarded_source_instruction_count": len(group_keys),
            "end_boundary_scope": (
                "end_only"
                if isinstance(endpoint[2], _MprojInternalPredicateJoin)
                else "materializable_or_declared"
            ),
        }
        position = (
            group_end
            if endpoint_is_delimiter and endpoint_starts_guard
            else group_end + (1 if endpoint_is_delimiter else 0)
        )
    return tuple(result), proofs


def _coalesce_exclusive_monitor_delimiters(
    *,
    delimiters: tuple[
        tuple[int, MprojDispatchKey, MprojBlockAnchor | None], ...
    ],
    source_instructions: tuple[MprojSourceInstruction, ...],
    instruction_effects: Mapping[
        tuple[int, str, int], Mapping[str, Any]
    ],
) -> tuple[tuple[int, MprojDispatchKey, MprojBlockAnchor | None], ...]:
    """Keep LDREX/STREX semantics in one independently entered unit.

    Fault metadata normally places an exact anchor at both exclusive memory
    operations.  Splitting at the STREX anchor loses the monitor established
    by the preceding LDREX and can only prove the read half.  Remove that one
    internal delimiter when the complete source slice, from the previous
    exact entry through the store-exclusive, contains a well-formed monitor
    sequence.  The following anchor remains the exact exit and all individual
    fault metadata remains available to the ordered event contract.

    This is semantic and corpus-independent: an unmatched store-exclusive,
    an intervening write, an ISA/binding transition, or a missing following
    endpoint remains split and therefore fails closed.
    """

    if len(delimiters) < 3:
        return delimiters
    result = [delimiters[0]]
    for position in range(1, len(delimiters) - 1):
        current = delimiters[position]
        previous = result[-1]
        _, start_key, _ = previous
        _, current_key, _ = current
        if (
            start_key.isa_state is not current_key.isa_state
            or start_key.bindings_index != current_key.bindings_index
            or current_key.guest_pc <= start_key.guest_pc
        ):
            result.append(current)
            continue
        interval_effects = []
        current_events: list[dict[str, Any]] = []
        for instruction in source_instructions:
            if instruction.isa_state is not start_key.isa_state:
                continue
            if not start_key.guest_pc <= instruction.guest_pc <= current_key.guest_pc:
                continue
            effect = instruction_effects.get(instruction.identity)
            if effect is None:
                interval_effects = []
                break
            events = _source_memory_events(effect)
            interval_effects.extend(events)
            if instruction.guest_pc == current_key.guest_pc:
                current_events.extend(events)
        kinds = [str(item.get("semantic_kind", "ordinary")) for item in interval_effects]
        if (
            any(item.get("semantic_kind") == "exclusive-write" for item in current_events)
            and "exclusive-read" in kinds
            and "exclusive-write" in kinds
            and _complete_exclusive_monitor_sequence(interval_effects)
        ):
            continue
        result.append(current)
    result.append(delimiters[-1])
    return tuple(result)


def _complete_exclusive_monitor_sequence(events: list[dict[str, Any]]) -> bool:
    """Require every store-exclusive to consume a live in-slice monitor."""

    monitor_live = False
    saw_pair = False
    for event in events:
        kind = event.get("semantic_kind", "ordinary")
        if kind == "exclusive-read":
            monitor_live = True
        elif kind == "exclusive-write":
            if not monitor_live:
                return False
            monitor_live = False
            saw_pair = True
        elif monitor_live and event.get("access_class") in {"write", "read_write"}:
            return False
    return saw_pair

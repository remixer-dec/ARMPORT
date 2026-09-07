"""Indexed, auditable ARM-source ownership for Mproj verification units."""

from __future__ import annotations

import copy
from bisect import bisect_left, bisect_right
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from .io import read_json, read_jsonl, stable_digest, write_gzip_jsonl, write_json
from .mproj_bridge import (
    MprojCache,
    MprojCacheError,
    _packet_ranges,
    _source_instruction_mappings,
)
from .mproj_cfg import source_control_descriptor
from .mproj_dispatcher import MprojDispatchKey, MprojIsaState
from .mproj_verification_ir import MprojSourceInstruction


MPROJ_SOURCE_OWNERSHIP_SCHEMA_VERSION = 1
MPROJ_SOURCE_OWNERSHIP_VERSION = (
    "indexed-contextual-owner-v6-packet-subfragment-candidate-union"
)
_EMPTY_SLOT = 0xFFFF_FFFF


@dataclass(frozen=True, slots=True)
class MprojSourceOwnershipProof:
    owner_fragment_index: int
    initial_candidates: tuple[int, ...]
    constraint_steps: tuple[dict[str, Any], ...]
    selected_fragment: int
    proof_id: str

    @classmethod
    def create(
        cls,
        *,
        owner_fragment_index: int,
        initial_candidates: tuple[int, ...],
        constraint_steps: tuple[dict[str, Any], ...],
        selected_fragment: int,
    ) -> "MprojSourceOwnershipProof":
        body = {
            "schema_version": MPROJ_SOURCE_OWNERSHIP_SCHEMA_VERSION,
            "ownership_version": MPROJ_SOURCE_OWNERSHIP_VERSION,
            "owner_fragment_index": owner_fragment_index,
            "initial_candidates": list(initial_candidates),
            "constraint_steps": list(constraint_steps),
            "selected_fragment": selected_fragment,
        }
        return cls(
            owner_fragment_index,
            initial_candidates,
            constraint_steps,
            selected_fragment,
            stable_digest(body),
        )

    def as_record(self) -> dict[str, Any]:
        return {
            "method": MPROJ_SOURCE_OWNERSHIP_VERSION,
            "owner_fragment_index": self.owner_fragment_index,
            "initial_candidates": list(self.initial_candidates),
            "constraint_steps": list(self.constraint_steps),
            "selected_fragment": self.selected_fragment,
            "unique": True,
            "proof_id": self.proof_id,
        }


@dataclass(frozen=True, slots=True)
class MprojOwnershipRejection:
    reason: str
    initial_candidates: tuple[int, ...]
    constraint_steps: tuple[dict[str, Any], ...]
    remaining_candidates: tuple[int, ...]
    rejection_id: str

    @classmethod
    def create(
        cls,
        *,
        reason: str,
        initial_candidates: tuple[int, ...],
        constraint_steps: tuple[dict[str, Any], ...],
        remaining_candidates: tuple[int, ...],
    ) -> "MprojOwnershipRejection":
        body = {
            "schema_version": MPROJ_SOURCE_OWNERSHIP_SCHEMA_VERSION,
            "ownership_version": MPROJ_SOURCE_OWNERSHIP_VERSION,
            "reason": reason,
            "initial_candidates": list(initial_candidates),
            "constraint_steps": list(constraint_steps),
            "remaining_candidates": list(remaining_candidates),
        }
        return cls(
            reason,
            initial_candidates,
            constraint_steps,
            remaining_candidates,
            stable_digest(body),
        )


@dataclass(frozen=True, slots=True)
class MprojSourceOwnershipIndex:
    """Immutable O(1)/O(log n) lookup structure for source ownership joins."""

    instructions_by_owner: dict[int, tuple[MprojSourceInstruction, ...]]
    effects_by_owner: dict[int, tuple[dict[str, Any], ...]]
    all_boundaries: frozenset[tuple[int, MprojIsaState]]
    candidates_by_guest_key: dict[tuple[int, MprojIsaState], tuple[int, ...]]
    fragment_spans: dict[int, tuple[int, int]]
    graph_by_fragment: dict[int, dict[str, Any]]
    graph_by_dispatch_key: dict[tuple[int, MprojIsaState, int], tuple[int, ...]]
    predecessor_fragments: dict[int, tuple[int, ...]]
    successor_fragments: dict[int, tuple[int, ...]]
    metadata_endpoint_candidates: dict[
        tuple[int, MprojIsaState, int], tuple[int, ...]
    ]
    index_id: str

    @classmethod
    def build(
        cls,
        *,
        cache: MprojCache,
        source_path: Path,
        source_regions: tuple[Any, ...],
        packets: tuple[dict[str, Any], ...],
        graph_records: tuple[dict[str, Any], ...] = (),
        metadata_endpoints: Mapping[
            tuple[int, MprojIsaState, int], tuple[int, ...]
        ] | None = None,
        identity: Mapping[str, Any] | None = None,
        include_raw_elf_fallback: bool = True,
    ) -> "MprojSourceOwnershipIndex":
        ranges = _packet_ranges(source_path, list(packets))
        active = sorted(
            value for value in set(cache.fragment_hash_slots) if value != _EMPTY_SLOT
        )
        graph_by_fragment = {
            int(record["record_index"]): record
            for record in graph_records
            if record.get("record_kind") == "fragment"
        }
        spans: dict[int, tuple[int, int]] = {}
        span_groups: dict[
            tuple[MprojIsaState, int], dict[int, list[tuple[int, int]]]
        ] = {}
        for index, record in graph_by_fragment.items():
            try:
                key = _record_key(record)
                span = record["source_span"]
                start = int(str(span["start_guest_pc"]), 0)
                end = int(str(span["end_guest_pc_exclusive"]), 0)
            except (KeyError, TypeError, ValueError):
                continue
            if key is None or not 0 <= start < end <= 0x1_0000_0000:
                continue
            spans[index] = (start, end)
            span_groups.setdefault(
                (key.isa_state, key.bindings_index), {}
            ).setdefault(start, []).append((end, index))
        span_indexes = {
            identity: (
                tuple(sorted(values)),
                {
                    start: tuple(sorted(entries))
                    for start, entries in values.items()
                },
            )
            for identity, values in span_groups.items()
        }

        def graph_span_candidates(
            guest_pc: int, isa_state: MprojIsaState
        ) -> tuple[int, ...]:
            result: set[int] = set()
            for (candidate_isa, _), (starts, entries_by_start) in span_indexes.items():
                if candidate_isa is not isa_state:
                    continue
                position = bisect_right(starts, guest_pc) - 1
                if position < 0:
                    continue
                start = starts[position]
                result.update(
                    index
                    for end, index in entries_by_start[start]
                    if start <= guest_pc < end
                )
            return tuple(sorted(result))

        fragments_by_guest = sorted(
            (cache.fragments[index].guest_address, index, cache.fragments[index])
            for index in active
        )
        fragment_guest_pcs = tuple(item[0] for item in fragments_by_guest)
        futures_by_guest = sorted(
            (item.guest_address, index, item)
            for index, item in enumerate(cache.futures)
        )
        future_guest_pcs = tuple(item[0] for item in futures_by_guest)
        instructions_by_owner: dict[
            int, dict[tuple[int, str, int], MprojSourceInstruction]
        ] = {}
        effects_by_owner: dict[
            int, dict[tuple[int, str, int], dict[str, Any]]
        ] = {}
        candidate_owners: dict[tuple[int, str, int], set[int]] = {}
        conflicting_effects: set[tuple[int, tuple[int, str, int]]] = set()
        boundaries: set[tuple[int, MprojIsaState]] = set()
        control_cache: dict[tuple[int, str, int], dict[str, Any]] = {}
        control_decoders: dict[MprojIsaState, Any] = {}
        for packet in packets:
            start, end, _ = ranges[str(packet["function_id"])]
            fragment_left = bisect_left(fragment_guest_pcs, start)
            fragment_right = bisect_left(
                fragment_guest_pcs, end, lo=fragment_left
            )
            fragments = [
                (index, fragment)
                for _, index, fragment in fragments_by_guest[
                    fragment_left:fragment_right
                ]
            ]
            future_left = bisect_left(future_guest_pcs, start)
            future_right = bisect_left(future_guest_pcs, end, lo=future_left)
            futures = [
                (index, future)
                for _, index, future in futures_by_guest[future_left:future_right]
            ]
            mappings = _source_instruction_mappings(
                cache=cache,
                packet=packet,
                function_start=start,
                fragments=fragments,
                futures=futures,
            )
            by_offset = {
                int(item["offset"]): item
                for item in packet.get("instructions", ())
            }
            isa_state = (
                MprojIsaState.THUMB
                if str(packet.get("source_isa", "")).startswith("thumb")
                else MprojIsaState.ARM
            )
            for mapping in mappings:
                guest_pc = start + int(mapping["source_offset"])
                size = int(mapping["source_size"])
                instruction = MprojSourceInstruction(guest_pc, isa_state, size)
                boundaries.add((guest_pc, isa_state))
                boundaries.add((guest_pc + size, isa_state))
                raw = by_offset[int(mapping["source_offset"])]
                cache_candidates = tuple(mapping.get("cache_candidates") or ())
                direct_candidate_indices = tuple(
                    sorted(
                        {
                            int(item["fragment_index"])
                            for item in cache_candidates
                        }
                    )
                )
                candidate_indices = (
                    direct_candidate_indices
                    if direct_candidate_indices
                    else graph_span_candidates(guest_pc, isa_state)
                )
                candidate_owners.setdefault(instruction.identity, set()).update(
                    candidate_indices
                )
                effect_body = {
                    "side": "arm32_source",
                    "guest_pc": f"0x{guest_pc:x}",
                    "isa_state": isa_state.value,
                    "size": size,
                    "mnemonic": str(raw.get("mnemonic", "")).lower(),
                    "register_reads": sorted(
                        str(value) for value in raw.get("registers_read", ())
                    ),
                    "register_writes": sorted(
                        str(value) for value in raw.get("registers_written", ())
                    ),
                    "operands": copy.deepcopy(list(raw.get("operands", ()))),
                    "writeback": bool(raw.get("writeback")),
                }
                if "pc" in effect_body["register_writes"]:
                    control = control_cache.get(instruction.identity)
                    if control is None:
                        decoder = control_decoders.get(isa_state)
                        if decoder is None:
                            import capstone

                            decoder = capstone.Cs(
                                capstone.CS_ARCH_ARM,
                                (
                                    capstone.CS_MODE_THUMB
                                    if isa_state is MprojIsaState.THUMB
                                    else capstone.CS_MODE_ARM
                                )
                                | capstone.CS_MODE_LITTLE_ENDIAN,
                            )
                            decoder.detail = True
                            control_decoders[isa_state] = decoder
                        control = source_control_descriptor(
                            regions=source_regions,
                            guest_pc=guest_pc,
                            isa_state=isa_state,
                            size=size,
                            decoder=decoder,
                        )
                        control_cache[instruction.identity] = control
                    effect_body["control_flow"] = control
                effect = {**effect_body, "effect_id": stable_digest(effect_body)}
                for owner in candidate_indices:
                    key = instruction.identity
                    previous = instructions_by_owner.setdefault(owner, {}).setdefault(
                        key, instruction
                    )
                    if previous != instruction:
                        raise MprojCacheError(
                            "MPROJ_UNIT_BUILD_SOURCE_OWNERSHIP: conflicting instruction"
                        )
                    previous_effect = effects_by_owner.setdefault(owner, {}).setdefault(
                        key, effect
                    )
                    if previous_effect != effect:
                        conflicting_effects.add((owner, key))
                        effects_by_owner[owner][key] = min(
                            (previous_effect, effect),
                            key=lambda item: item["effect_id"],
                        )

        # Recover packet-known instructions for graph owners which received no
        # direct mapping.  A graph span can begin before a recovered function
        # packet yet contain exact packet-known subfragments later in the
        # range.  Keeping those instructions on the graph owner lets metadata
        # anchors form sound interior units without inventing an entry for the
        # unowned prefix.
        fallback_candidates_by_owner_instruction: dict[
            tuple[int, tuple[int, str, int]], tuple[int, ...]
        ] = {}
        packet_values_by_isa: dict[
            MprojIsaState,
            list[tuple[int, MprojSourceInstruction, Mapping[str, Any]]],
        ] = {state: [] for state in MprojIsaState}
        if graph_by_fragment:
            import capstone

            for packet in packets:
                packet_start, _, _ = ranges[str(packet["function_id"])]
                isa_state = (
                    MprojIsaState.THUMB
                    if str(packet.get("source_isa", "")).startswith("thumb")
                    else MprojIsaState.ARM
                )
                for raw in packet.get("instructions", ()):
                    instruction = MprojSourceInstruction(
                        packet_start + int(raw["offset"]),
                        isa_state,
                        int(raw["size"]),
                    )
                    packet_values_by_isa[isa_state].append(
                        (instruction.guest_pc, instruction, raw)
                    )
            for values in packet_values_by_isa.values():
                values.sort(key=lambda item: item[0])
            packet_pcs_by_isa = {
                state: tuple(item[0] for item in values)
                for state, values in packet_values_by_isa.items()
            }

            packet_fallback_by_owner: dict[
                int,
                tuple[tuple[MprojSourceInstruction, Mapping[str, Any]], ...],
            ] = {}
            fallback_owners_by_instruction: dict[
                tuple[int, str, int], set[int]
            ] = {}
            for owner, record in sorted(graph_by_fragment.items()):
                if owner in instructions_by_owner:
                    continue
                owner_key = _record_key(record)
                try:
                    span = record["source_span"]
                    span_start = int(str(span["start_guest_pc"]), 0)
                    span_end = int(str(span["end_guest_pc_exclusive"]), 0)
                except (KeyError, TypeError, ValueError):
                    continue
                if (
                    owner_key is None
                    or owner_key.guest_pc != span_start
                    or not 0 <= span_start < span_end <= 0x1_0000_0000
                ):
                    continue
                values = packet_values_by_isa[owner_key.isa_state]
                pcs = packet_pcs_by_isa[owner_key.isa_state]
                left = bisect_left(pcs, span_start)
                right = bisect_left(pcs, span_end, lo=left)
                selected = tuple(
                    (instruction, raw)
                    for _, instruction, raw in values[left:right]
                )
                if not selected:
                    continue
                packet_fallback_by_owner[owner] = selected
                for instruction, _ in selected:
                    fallback_owners_by_instruction.setdefault(
                        instruction.identity, set()
                    ).add(owner)
            packet_effect_cache: dict[
                tuple[int, str, int], dict[str, Any]
            ] = {}
            for owner, values in packet_fallback_by_owner.items():
                for instruction, raw in values:
                    key = instruction.identity
                    candidates = candidate_owners.setdefault(key, set())
                    candidates.update(fallback_owners_by_instruction[key])
                    effect = packet_effect_cache.get(key)
                    if effect is None:
                        effect_body = {
                            "side": "arm32_source",
                            "guest_pc": f"0x{instruction.guest_pc:x}",
                            "isa_state": instruction.isa_state.value,
                            "size": instruction.size,
                            "mnemonic": str(raw.get("mnemonic", "")).lower(),
                            "register_reads": sorted(
                                str(value)
                                for value in raw.get("registers_read", ())
                            ),
                            "register_writes": sorted(
                                str(value)
                                for value in raw.get("registers_written", ())
                            ),
                            "operands": copy.deepcopy(
                                list(raw.get("operands", ()))
                            ),
                            "writeback": bool(raw.get("writeback")),
                        }
                        if "pc" in effect_body["register_writes"]:
                            control = control_cache.get(key)
                            if control is None:
                                decoder = control_decoders.get(
                                    instruction.isa_state
                                )
                                if decoder is None:
                                    decoder = capstone.Cs(
                                        capstone.CS_ARCH_ARM,
                                        (
                                            capstone.CS_MODE_THUMB
                                            if instruction.isa_state
                                            is MprojIsaState.THUMB
                                            else capstone.CS_MODE_ARM
                                        )
                                        | capstone.CS_MODE_LITTLE_ENDIAN,
                                    )
                                    decoder.detail = True
                                    control_decoders[
                                        instruction.isa_state
                                    ] = decoder
                                control = source_control_descriptor(
                                    regions=source_regions,
                                    guest_pc=instruction.guest_pc,
                                    isa_state=instruction.isa_state,
                                    size=instruction.size,
                                    decoder=decoder,
                                )
                                control_cache[key] = control
                            effect_body["control_flow"] = control
                        effect = {
                            **effect_body,
                            "effect_id": stable_digest(effect_body),
                        }
                        packet_effect_cache[key] = effect
                    instructions_by_owner.setdefault(owner, {})[key] = instruction
                    effects_by_owner.setdefault(owner, {})[key] = effect
                    fallback_candidates_by_owner_instruction[(owner, key)] = (
                        tuple(sorted(candidates))
                    )
                    boundaries.add((instruction.guest_pc, instruction.isa_state))
                    boundaries.add(
                        (
                            instruction.guest_pc + instruction.size,
                            instruction.isa_state,
                        )
                    )

        # Some retained Mproj fragments cover executable source ranges which
        # are absent from function packets (for example cold/internal ranges
        # with no recovered function entry).  The graph already binds those
        # fragments to exact source spans, so decode the immutable ELF bytes
        # directly rather than treating the source instructions as missing.
        #
        # This fallback is deliberately additive and non-invasive: a span is
        # considered only for an owner with no packet-derived instructions,
        # and it is rejected if any decoded instruction already has direct
        # packet ownership.  Thus existing direct ownership proofs and unit
        # identities remain unchanged.  Overlapping fallback spans retain all
        # candidates and are resolved (or rejected as ambiguous) by the same
        # exact contextual proof below.
        fallback_by_owner: dict[
            int,
            tuple[
                tuple[MprojSourceInstruction, dict[str, Any]], ...
            ],
        ] = {}
        if graph_by_fragment and include_raw_elf_fallback:
            import capstone
            from capstone import arm_const

            from .extract import _instruction_details

            fallback_decoders: dict[MprojIsaState, Any] = {}
            for owner, record in sorted(graph_by_fragment.items()):
                if owner in instructions_by_owner:
                    continue
                owner_key = _record_key(record)
                try:
                    span = record["source_span"]
                    span_start = int(str(span["start_guest_pc"]), 0)
                    span_end = int(str(span["end_guest_pc_exclusive"]), 0)
                except (KeyError, TypeError, ValueError):
                    continue
                if (
                    owner_key is None
                    or owner_key.guest_pc != span_start
                    or not 0 <= span_start < span_end <= 0x1_0000_0000
                ):
                    continue
                region = next(
                    (
                        item
                        for item in source_regions
                        if int(item.start) <= span_start
                        and span_end <= int(item.start) + len(item.data)
                    ),
                    None,
                )
                if region is None:
                    continue
                decoder = fallback_decoders.get(owner_key.isa_state)
                if decoder is None:
                    decoder = capstone.Cs(
                        capstone.CS_ARCH_ARM,
                        (
                            capstone.CS_MODE_THUMB
                            if owner_key.isa_state is MprojIsaState.THUMB
                            else capstone.CS_MODE_ARM
                        )
                        | capstone.CS_MODE_LITTLE_ENDIAN,
                    )
                    decoder.detail = True
                    decoder.skipdata = False
                    fallback_decoders[owner_key.isa_state] = decoder
                offset = span_start - int(region.start)
                decoded = tuple(
                    decoder.disasm(
                        region.data[offset : offset + span_end - span_start],
                        span_start,
                    )
                )
                cursor = span_start
                values: list[tuple[MprojSourceInstruction, dict[str, Any]]] = []
                try:
                    for decoded_instruction in decoded:
                        if int(decoded_instruction.address) != cursor:
                            values = []
                            break
                        raw, _, _ = _instruction_details(
                            instruction=decoded_instruction,
                            function_start=span_start,
                            relocation=None,
                            direct_label=None,
                            arm_const=arm_const,
                        )
                        instruction = MprojSourceInstruction(
                            int(decoded_instruction.address),
                            owner_key.isa_state,
                            int(decoded_instruction.size),
                        )
                        effect_body = {
                            "side": "arm32_source",
                            "guest_pc": f"0x{instruction.guest_pc:x}",
                            "isa_state": owner_key.isa_state.value,
                            "size": instruction.size,
                            "mnemonic": str(raw.get("mnemonic", "")).lower(),
                            "register_reads": sorted(
                                str(value)
                                for value in raw.get("registers_read", ())
                            ),
                            "register_writes": sorted(
                                str(value)
                                for value in raw.get("registers_written", ())
                            ),
                            "operands": copy.deepcopy(
                                list(raw.get("operands", ()))
                            ),
                            "writeback": bool(raw.get("writeback")),
                        }
                        if "pc" in effect_body["register_writes"]:
                            effect_body["control_flow"] = (
                                source_control_descriptor(
                                    regions=source_regions,
                                    guest_pc=instruction.guest_pc,
                                    isa_state=owner_key.isa_state,
                                    size=instruction.size,
                                    decoder=decoder,
                                )
                            )
                        values.append(
                            (
                                instruction,
                                {
                                    **effect_body,
                                    "effect_id": stable_digest(effect_body),
                                },
                            )
                        )
                        cursor += instruction.size
                except (AttributeError, TypeError, ValueError, capstone.CsError):
                    values = []
                if (
                    not values
                    or cursor != span_end
                    or any(
                        instruction.identity in candidate_owners
                        for instruction, _ in values
                    )
                ):
                    continue
                fallback_by_owner[owner] = tuple(values)

        for owner, values in fallback_by_owner.items():
            for instruction, _ in values:
                candidate_owners.setdefault(instruction.identity, set()).add(owner)
        for owner, values in fallback_by_owner.items():
            for instruction, effect in values:
                key = instruction.identity
                instructions_by_owner.setdefault(owner, {})[key] = instruction
                effects_by_owner.setdefault(owner, {})[key] = effect
                boundaries.add((instruction.guest_pc, instruction.isa_state))
                boundaries.add(
                    (instruction.guest_pc + instruction.size, instruction.isa_state)
                )
        instruction_result = {
            owner: tuple(value[key] for key in sorted(value))
            for owner, value in instructions_by_owner.items()
        }
        effect_result: dict[int, tuple[dict[str, Any], ...]] = {}
        for owner, values in effects_by_owner.items():
            result: list[dict[str, Any]] = []
            for key in sorted(values):
                candidates = list(
                    fallback_candidates_by_owner_instruction.get(
                        (owner, key), tuple(sorted(candidate_owners.get(key, ())))
                    )
                )
                body = {
                    field: copy.deepcopy(item)
                    for field, item in values[key].items()
                    if field != "effect_id"
                }
                body.update(
                    {
                        "cache_candidate_count": len(candidates),
                        "cache_candidate_fragment_indices": candidates,
                        "source_effect_conflict": (owner, key)
                        in conflicting_effects,
                    }
                )
                result.append({**body, "effect_id": stable_digest(body)})
            effect_result[owner] = tuple(result)

        by_key: dict[tuple[int, MprojIsaState, int], list[int]] = {}
        successors: dict[int, set[int]] = {index: set() for index in graph_by_fragment}
        predecessors: dict[int, set[int]] = {index: set() for index in graph_by_fragment}
        for index, record in graph_by_fragment.items():
            try:
                key_record = record["key"]
                key = (
                    int(str(key_record["guest_pc"]), 0),
                    MprojIsaState(str(key_record["isa_state"])),
                    int(key_record["bindings_index"]),
                )
                by_key.setdefault(key, []).append(index)
            except (KeyError, TypeError, ValueError):
                continue
            for edge in record.get("future_edges", ()):
                for target in edge.get("target_fragment_indices", ()):
                    target_index = int(target)
                    if target_index in graph_by_fragment:
                        successors[index].add(target_index)
                        predecessors.setdefault(target_index, set()).add(index)
        guest_candidates: dict[tuple[int, MprojIsaState], set[int]] = {}
        for owner, owner_effects in effect_result.items():
            for effect in owner_effects:
                guest_pc = int(str(effect["guest_pc"]), 0)
                isa_state = MprojIsaState(str(effect["isa_state"]))
                guest_candidates.setdefault((guest_pc, isa_state), set()).update(
                    int(value)
                    for value in effect.get(
                        "cache_candidate_fragment_indices", (owner,)
                    )
                )
        identity_body = {
            "schema_version": MPROJ_SOURCE_OWNERSHIP_SCHEMA_VERSION,
            "ownership_version": MPROJ_SOURCE_OWNERSHIP_VERSION,
            "cache_sha256": cache.sha256,
            "input_identity": copy.deepcopy(dict(identity or {})),
            "candidate_digest": stable_digest(
                [
                    [pc, isa.value, sorted(values)]
                    for (pc, isa), values in sorted(
                        guest_candidates.items(), key=lambda item: (item[0][0], item[0][1].value)
                    )
                ]
            ),
            "graph_record_ids_digest": stable_digest(
                sorted(str(item.get("record_id", "")) for item in graph_records)
            ),
        }
        return cls(
            instruction_result,
            effect_result,
            frozenset(boundaries),
            {key: tuple(sorted(value)) for key, value in guest_candidates.items()},
            spans,
            graph_by_fragment,
            {key: tuple(sorted(value)) for key, value in by_key.items()},
            {key: tuple(sorted(value)) for key, value in predecessors.items()},
            {key: tuple(sorted(value)) for key, value in successors.items()},
            dict(metadata_endpoints or {}),
            stable_digest(identity_body),
        )

    def candidates_for_pc(
        self, guest_pc: int, isa_state: MprojIsaState
    ) -> tuple[int, ...]:
        return self.candidates_by_guest_key.get((guest_pc, isa_state), ())

    def write_cache(
        self,
        path: Path,
        *,
        input_identity: Mapping[str, Any],
    ) -> None:
        """Persist the immutable 521k-PC join in canonical compressed form."""

        records = (
            {
                "owner_fragment_index": owner,
                "instructions": [
                    item.as_record()
                    for item in self.instructions_by_owner.get(owner, ())
                ],
                "effects": list(self.effects_by_owner.get(owner, ())),
            }
            for owner in sorted(
                set(self.instructions_by_owner) | set(self.effects_by_owner)
            )
        )
        write_gzip_jsonl(path, records)
        manifest = {
            "schema_version": MPROJ_SOURCE_OWNERSHIP_SCHEMA_VERSION,
            "ownership_version": MPROJ_SOURCE_OWNERSHIP_VERSION,
            "cache_sha256": str(input_identity.get("cache_sha256", "")),
            "input_identity": copy.deepcopy(dict(input_identity)),
            "owners": len(self.instructions_by_owner),
            "index_id": self.index_id,
        }
        write_json(Path(str(path) + ".manifest.json"), manifest)

    @classmethod
    def load_cache(
        cls,
        path: Path,
        *,
        cache: MprojCache,
        graph_records: tuple[dict[str, Any], ...],
        input_identity: Mapping[str, Any],
    ) -> "MprojSourceOwnershipIndex":
        manifest = read_json(Path(str(path) + ".manifest.json"))
        if (
            manifest.get("schema_version") != MPROJ_SOURCE_OWNERSHIP_SCHEMA_VERSION
            or manifest.get("ownership_version") != MPROJ_SOURCE_OWNERSHIP_VERSION
            or manifest.get("cache_sha256") != cache.sha256
            or manifest.get("input_identity") != dict(input_identity)
        ):
            raise MprojCacheError("MPROJ_SOURCE_OWNERSHIP_CACHE: identity differs")
        instructions: dict[int, tuple[MprojSourceInstruction, ...]] = {}
        effects: dict[int, tuple[dict[str, Any], ...]] = {}
        for record in read_jsonl(path):
            owner = int(record["owner_fragment_index"])
            if owner in instructions:
                raise MprojCacheError("MPROJ_SOURCE_OWNERSHIP_CACHE: duplicate owner")
            instructions[owner] = tuple(
                MprojSourceInstruction.from_record(item)
                for item in record.get("instructions", ())
            )
            effects[owner] = tuple(
                copy.deepcopy(dict(item)) for item in record.get("effects", ())
            )
        value = _assemble_loaded_index(
            cache=cache,
            instructions=instructions,
            effects=effects,
            graph_records=graph_records,
            identity=input_identity,
        )
        if (
            manifest.get("owners") != len(value.instructions_by_owner)
            or manifest.get("index_id") != value.index_id
        ):
            raise MprojCacheError("MPROJ_SOURCE_OWNERSHIP_CACHE: content differs")
        return value

    @classmethod
    def load_filtered_cache(
        cls,
        path: Path,
        *,
        cache: MprojCache,
        graph_records: tuple[dict[str, Any], ...],
        graph_record_ids_digest: str,
        input_identity: Mapping[str, Any],
        owner_fragment_indices: frozenset[int],
    ) -> "MprojSourceOwnershipIndex":
        """Validate the complete cache while retaining only selected owners.

        The full candidate and boundary indexes are streamed and contribute to
        the original index identity.  Large per-owner effect arrays are kept
        only for the requested construction scope.
        """

        manifest = read_json(Path(str(path) + ".manifest.json"))
        if (
            manifest.get("schema_version") != MPROJ_SOURCE_OWNERSHIP_SCHEMA_VERSION
            or manifest.get("ownership_version") != MPROJ_SOURCE_OWNERSHIP_VERSION
            or manifest.get("cache_sha256") != cache.sha256
            or manifest.get("input_identity") != dict(input_identity)
            or len(graph_record_ids_digest) != 64
        ):
            raise MprojCacheError("MPROJ_SOURCE_OWNERSHIP_CACHE: identity differs")
        selected_instructions: dict[int, tuple[MprojSourceInstruction, ...]] = {}
        selected_effects: dict[int, tuple[dict[str, Any], ...]] = {}
        boundaries: set[tuple[int, MprojIsaState]] = set()
        guest_candidates: dict[tuple[int, MprojIsaState], set[int]] = {}
        seen_owners: set[int] = set()
        for record in read_jsonl(path):
            owner = int(record["owner_fragment_index"])
            if owner in seen_owners:
                raise MprojCacheError("MPROJ_SOURCE_OWNERSHIP_CACHE: duplicate owner")
            seen_owners.add(owner)
            raw_instructions = tuple(record.get("instructions", ()))
            raw_effects = tuple(record.get("effects", ()))
            if len(raw_instructions) != len(raw_effects):
                raise MprojCacheError(
                    "MPROJ_SOURCE_OWNERSHIP_CACHE: owner shapes differ"
                )
            retained: list[MprojSourceInstruction] = []
            for raw_instruction, effect in zip(
                raw_instructions, raw_effects, strict=True
            ):
                instruction = MprojSourceInstruction.from_record(raw_instruction)
                boundaries.add((instruction.guest_pc, instruction.isa_state))
                boundaries.add(
                    (instruction.guest_pc + instruction.size, instruction.isa_state)
                )
                guest_candidates.setdefault(
                    (instruction.guest_pc, instruction.isa_state), set()
                ).update(effect.get("cache_candidate_fragment_indices", ()))
                if owner in owner_fragment_indices:
                    retained.append(instruction)
            if owner in owner_fragment_indices:
                selected_instructions[owner] = tuple(retained)
                selected_effects[owner] = tuple(
                    copy.deepcopy(dict(item)) for item in raw_effects
                )
        normalized_guest_candidates = {
            key: {int(value) for value in candidates}
            for key, candidates in guest_candidates.items()
        }
        identity_body = {
            "schema_version": MPROJ_SOURCE_OWNERSHIP_SCHEMA_VERSION,
            "ownership_version": MPROJ_SOURCE_OWNERSHIP_VERSION,
            "cache_sha256": cache.sha256,
            "input_identity": copy.deepcopy(dict(input_identity)),
            "candidate_digest": stable_digest(
                [
                    [pc, isa.value, sorted(values)]
                    for (pc, isa), values in sorted(
                        normalized_guest_candidates.items(),
                        key=lambda item: (item[0][0], item[0][1].value),
                    )
                ]
            ),
            "graph_record_ids_digest": graph_record_ids_digest,
        }
        index_id = stable_digest(identity_body)
        if (
            manifest.get("owners") != len(seen_owners)
            or manifest.get("index_id") != index_id
        ):
            raise MprojCacheError("MPROJ_SOURCE_OWNERSHIP_CACHE: content differs")
        partial = _assemble_loaded_index(
            cache=cache,
            instructions=selected_instructions,
            effects=selected_effects,
            graph_records=graph_records,
            identity=input_identity,
        )
        return cls(
            selected_instructions,
            selected_effects,
            frozenset(boundaries),
            {
                key: tuple(sorted(value))
                for key, value in normalized_guest_candidates.items()
            },
            partial.fragment_spans,
            partial.graph_by_fragment,
            partial.graph_by_dispatch_key,
            partial.predecessor_fragments,
            partial.successor_fragments,
            partial.metadata_endpoint_candidates,
            index_id,
        )

    def resolve_interval(
        self,
        *,
        start_key: MprojDispatchKey,
        end_key: MprojDispatchKey,
        effects: tuple[dict[str, Any], ...],
        expected_fragment_index: int | None = None,
        declared_successor_indices: tuple[int, ...] = (),
        cfg_compatible_indices: tuple[int, ...] | None = None,
        effect_compatible_indices: tuple[int, ...] | None = None,
    ) -> MprojSourceOwnershipProof | MprojOwnershipRejection:
        """Apply exact constraints in order; never rank or score candidates."""

        candidate_sets = [
            {
                int(value)
                for value in effect.get("cache_candidate_fragment_indices", ())
            }
            for effect in effects
        ]
        initial = tuple(sorted(set.union(*candidate_sets))) if candidate_sets else ()
        remaining = set.intersection(*candidate_sets) if candidate_sets else set()
        steps: list[dict[str, Any]] = []

        def constrain(name: str, allowed: set[int]) -> None:
            nonlocal remaining
            remaining &= allowed
            steps.append(
                {
                    "constraint": name,
                    "candidates_remaining": sorted(remaining),
                }
            )

        steps.append(
            {
                "constraint": "candidate_intersection_every_instruction",
                "candidates_remaining": sorted(remaining),
            }
        )
        endpoint_candidates = set(
            self.metadata_endpoint_candidates.get(
                (start_key.guest_pc, start_key.isa_state, start_key.bindings_index),
                remaining,
            )
        ) & set(
            self.metadata_endpoint_candidates.get(
                (end_key.guest_pc, end_key.isa_state, end_key.bindings_index),
                remaining,
            )
        )
        constrain("exact_start_end_metadata_keys", endpoint_candidates)
        same_identity = {
            index
            for index in remaining
            if (
                (record := self.graph_by_fragment.get(index)) is not None
                and _record_key(record) is not None
                and _record_key(record).isa_state is start_key.isa_state
                and _record_key(record).bindings_index == start_key.bindings_index
                and end_key.isa_state is start_key.isa_state
                and end_key.bindings_index == start_key.bindings_index
            )
        }
        constrain("same_isa_and_binding", same_identity)
        constrain(
            "complete_source_span",
            {
                index
                for index in remaining
                if index in self.fragment_spans
                and self.fragment_spans[index][0] <= start_key.guest_pc
                and end_key.guest_pc <= self.fragment_spans[index][1]
            },
        )
        # An owner entry is graph-reachable when it is a root or has at least
        # one declared predecessor.  More precise caller filtering can supply
        # endpoint candidates without changing this deterministic algorithm.
        constrain(
            "graph_predecessor_reaches_entry",
            {
                index
                for index in remaining
                if index in self.predecessor_fragments
                or index in self.graph_by_fragment
            },
        )
        if declared_successor_indices:
            declared = set(declared_successor_indices)
            constrain(
                "graph_successor_matches_declared_exits",
                {
                    index
                    for index in remaining
                    if declared & set(self.successor_fragments.get(index, ()))
                },
            )
        else:
            constrain("graph_successor_matches_declared_exits", set(remaining))
        constrain(
            "source_cache_cfg_shapes_pair_exactly",
            set(remaining if cfg_compatible_indices is None else cfg_compatible_indices),
        )
        conflict_free = {
            index
            for index in remaining
            if not any(item.get("source_effect_conflict") is True for item in effects)
        }
        if effect_compatible_indices is not None:
            conflict_free &= set(effect_compatible_indices)
        constrain("normalized_effects_have_no_conflicts", conflict_free)
        result = tuple(sorted(remaining))
        if len(result) == 1 and (
            expected_fragment_index is None or result[0] == expected_fragment_index
        ):
            return MprojSourceOwnershipProof.create(
                owner_fragment_index=result[0],
                initial_candidates=initial,
                constraint_steps=tuple(steps),
                selected_fragment=result[0],
            )
        return MprojOwnershipRejection.create(
            reason="missing" if not result else "ambiguous",
            initial_candidates=initial,
            constraint_steps=tuple(steps),
            remaining_candidates=result,
        )

    def legacy_contextual_proof(
        self,
        *,
        fragment_index: int,
        start_key: MprojDispatchKey,
        end_key: MprojDispatchKey,
        effects: tuple[dict[str, Any], ...],
    ) -> dict[str, Any] | None:
        """Return the byte-identical V8 proof while code is extracted."""

        return contextual_source_owner_proof(
            fragment_index=fragment_index,
            start_key=start_key,
            end_key=end_key,
            effects=effects,
            graph_by_fragment=self.graph_by_fragment,
        )


def contextual_source_owner_proof(
    *,
    fragment_index: int,
    start_key: MprojDispatchKey,
    end_key: MprojDispatchKey,
    effects: tuple[dict[str, Any], ...],
    graph_by_fragment: Mapping[int, dict[str, Any]],
) -> dict[str, Any] | None:
    """V8-compatible exact interval owner proof, moved without policy drift."""

    if not effects or any(item.get("source_effect_conflict") is True for item in effects):
        return None
    candidate_sets = []
    for effect in effects:
        candidates = {
            int(value)
            for value in effect.get("cache_candidate_fragment_indices", ())
        }
        if not candidates:
            return None
        candidate_sets.append(candidates)
    common = set.intersection(*candidate_sets)
    if all(values == {fragment_index} for values in candidate_sets):
        body = {
            "method": "per_instruction_unique_owner_v1",
            "owner_fragment_index": fragment_index,
            "source_entry": start_key.as_record(),
            "source_exit": end_key.as_record(),
            "per_instruction_candidate_sets_digest": stable_digest(
                [sorted(values) for values in candidate_sets]
            ),
            "common_candidate_fragment_indices": [fragment_index],
            "contextually_compatible_records": [],
            "unique": True,
        }
        return {**body, "proof_id": stable_digest(body)}
    contextual: list[int] = []
    context_records: list[dict[str, Any]] = []
    for candidate in sorted(common):
        record = graph_by_fragment.get(candidate)
        if record is None:
            continue
        try:
            key = _record_key(record)
            span = record["source_span"]
            span_start = int(str(span["start_guest_pc"]), 0)
            span_end = int(str(span["end_guest_pc_exclusive"]), 0)
        except (KeyError, TypeError, ValueError):
            continue
        if key is not None and (
            key.bindings_index == start_key.bindings_index
            and key.isa_state is start_key.isa_state
            and start_key.isa_state is end_key.isa_state
            and span_start <= start_key.guest_pc
            and end_key.guest_pc <= span_end
        ):
            contextual.append(candidate)
            context_records.append(
                {
                    "fragment_index": candidate,
                    "record_id": record["record_id"],
                    "entry_key": record["key"],
                    "source_span": span,
                    "future_edge_ids": sorted(
                        str(item.get("edge_id"))
                        for item in record.get("future_edges", ())
                        if item.get("edge_id") is not None
                    ),
                }
            )
    if contextual != [fragment_index]:
        return None
    body = {
        "method": "interval_candidate_intersection_plus_graph_context_v1",
        "owner_fragment_index": fragment_index,
        "source_entry": start_key.as_record(),
        "source_exit": end_key.as_record(),
        "per_instruction_candidate_sets_digest": stable_digest(
            [sorted(values) for values in candidate_sets]
        ),
        "common_candidate_fragment_indices": sorted(common),
        "contextually_compatible_records": context_records,
        "unique": True,
    }
    return {**body, "proof_id": stable_digest(body)}


def _record_key(record: Mapping[str, Any]) -> MprojDispatchKey | None:
    try:
        value = record["key"]
        return MprojDispatchKey(
            guest_pc=int(str(value["guest_pc"]), 0),
            isa_state=MprojIsaState(str(value["isa_state"])),
            bindings_index=int(value["bindings_index"]),
        )
    except (KeyError, TypeError, ValueError):
        return None


def _assemble_loaded_index(
    *,
    cache: MprojCache,
    instructions: dict[int, tuple[MprojSourceInstruction, ...]],
    effects: dict[int, tuple[dict[str, Any], ...]],
    graph_records: tuple[dict[str, Any], ...],
    identity: Mapping[str, Any],
) -> MprojSourceOwnershipIndex:
    boundaries: set[tuple[int, MprojIsaState]] = set()
    guest_candidates: dict[tuple[int, MprojIsaState], set[int]] = {}
    for owner, values in instructions.items():
        owner_effects = effects.get(owner, ())
        if len(values) != len(owner_effects):
            raise MprojCacheError("MPROJ_SOURCE_OWNERSHIP_CACHE: owner shapes differ")
        for instruction, effect in zip(values, owner_effects, strict=True):
            boundaries.add((instruction.guest_pc, instruction.isa_state))
            boundaries.add(
                (instruction.guest_pc + instruction.size, instruction.isa_state)
            )
            guest_candidates.setdefault(
                (instruction.guest_pc, instruction.isa_state), set()
            ).update(
                int(value)
                for value in effect.get("cache_candidate_fragment_indices", ())
            )
    graph_by_fragment = {
        int(record["record_index"]): record
        for record in graph_records
        if record.get("record_kind") == "fragment"
    }
    spans: dict[int, tuple[int, int]] = {}
    by_key: dict[tuple[int, MprojIsaState, int], list[int]] = {}
    successors: dict[int, set[int]] = {index: set() for index in graph_by_fragment}
    predecessors: dict[int, set[int]] = {index: set() for index in graph_by_fragment}
    for index, record in graph_by_fragment.items():
        key = _record_key(record)
        try:
            span = record["source_span"]
            spans[index] = (
                int(str(span["start_guest_pc"]), 0),
                int(str(span["end_guest_pc_exclusive"]), 0),
            )
        except (KeyError, TypeError, ValueError):
            pass
        if key is not None:
            by_key.setdefault(
                (key.guest_pc, key.isa_state, key.bindings_index), []
            ).append(index)
        for edge in record.get("future_edges", ()):
            for target in edge.get("target_fragment_indices", ()):
                target_index = int(target)
                if target_index in graph_by_fragment:
                    successors[index].add(target_index)
                    predecessors.setdefault(target_index, set()).add(index)
    identity_body = {
        "schema_version": MPROJ_SOURCE_OWNERSHIP_SCHEMA_VERSION,
        "ownership_version": MPROJ_SOURCE_OWNERSHIP_VERSION,
        "cache_sha256": cache.sha256,
        "input_identity": copy.deepcopy(dict(identity)),
        "candidate_digest": stable_digest(
            [
                [pc, isa.value, sorted(values)]
                for (pc, isa), values in sorted(
                    guest_candidates.items(),
                    key=lambda item: (item[0][0], item[0][1].value),
                )
            ]
        ),
        "graph_record_ids_digest": stable_digest(
            sorted(str(item.get("record_id", "")) for item in graph_records)
        ),
    }
    return MprojSourceOwnershipIndex(
        instructions,
        effects,
        frozenset(boundaries),
        {key: tuple(sorted(value)) for key, value in guest_candidates.items()},
        spans,
        graph_by_fragment,
        {key: tuple(sorted(value)) for key, value in by_key.items()},
        {key: tuple(sorted(value)) for key, value in predecessors.items()},
        {key: tuple(sorted(value)) for key, value in successors.items()},
        {},
        stable_digest(identity_body),
    )


_contextual_source_owner_proof = contextual_source_owner_proof

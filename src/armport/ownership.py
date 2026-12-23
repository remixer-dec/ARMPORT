"""Deterministic executable-byte ownership for stripped ARM modules."""

from __future__ import annotations

from bisect import bisect_right
from collections import defaultdict
from io import BytesIO
import re
from typing import Any, Iterable

from elftools.elf.elffile import ELFFile

from .extract_elf import marked_data_ranges
from .io import stable_digest
from .sr_contract import GUEST_TO_HOST_W

OWNERSHIP_SCHEMA_VERSION = 1
NATIVE_OWNERSHIP_PLAN_SCHEMA_VERSION = 2
_SYMBOL_NAME = re.compile(r"^[A-Za-z_.$][A-Za-z0-9_.$]*$")
_STATEFUL_NATIVE_REGISTERS = {
    **{f"r{number}": GUEST_TO_HOST_W[f"r{number}"] for number in range(12)},
    "r12": "w16",
    "ip": "w16",
    "sp": "sp",
    "lr": "x30",
}


def build_executable_ownership(
    inventory: dict[str, Any],
    functions: Iterable[dict[str, Any]],
    rejected_decode: Iterable[dict[str, Any]],
    *,
    image: bytes | None = None,
) -> dict[str, Any]:
    """Partition every executable section from exact extraction evidence.

    Candidate ranges are observations, not ownership.  The sweep below keeps
    all observations, gives accepted code/data/padding precedence over a failed
    overlapping interpretation, and records true cross-owner overlap as a
    shared contract instead of counting the bytes twice.
    """

    sections = {
        int(section["index"]): section
        for section in inventory.get("sections", [])
        if section.get("flags", {}).get("executable")
        and int(section.get("size", 0)) > 0
    }
    claims: dict[int, list[dict[str, Any]]] = defaultdict(list)
    groups: dict[str, dict[str, Any]] = {}
    instruction_locations: set[tuple[int, int, int]] = set()
    module_id = None

    for function in functions:
        if module_id is None and function.get('module_id'):
            module_id = str(function['module_id'])
        evidence = function.get("extraction_evidence") or {}
        boundary = evidence.get("boundary") or {}
        section_index = _integer(boundary.get("section_index"))
        section_offset = _integer(boundary.get("section_offset"))
        size = _integer(boundary.get("size"))
        if (
            section_index not in sections
            or section_offset is None
            or size is None
            or size <= 0
        ):
            continue
        owner_id = str(function["function_id"])
        ownership = evidence.get("ownership") or {}
        group_id = str(ownership.get("group_id") or f"owner:{owner_id}")
        groups[group_id] = {
            "group_id": group_id,
            "contract": str(
                ownership.get("contract") or "exclusive_function"
            ),
            "translated_once": bool(ownership.get("translated_once", True)),
            "owners": [owner_id],
            "entries": list(ownership.get("entries") or []),
        }
        regions = evidence.get("regions")
        if not isinstance(regions, list) or not regions:
            regions = [
                {
                    "offset": 0,
                    "size": size,
                    "kind": "code",
                    "evidence": "complete_function_packet",
                }
            ]
        _append_claims(
            claims[section_index],
            owner_id=owner_id,
            group_id=group_id,
            status="accepted",
            mode=(
                "thumb"
                if str(function.get("source_isa", "")).startswith("thumb")
                else "arm"
                if str(function.get("source_isa", "")) == "arm"
                else None
            ),
            boundary_offset=section_offset,
            boundary_size=size,
            regions=regions,
        )
        for instruction in function.get("instructions", []):
            if not isinstance(instruction, dict):
                continue
            offset = _integer(instruction.get("offset"))
            instruction_size = _integer(instruction.get("size"))
            if offset is None or instruction_size is None or instruction_size <= 0:
                continue
            instruction_locations.add(
                (section_index, section_offset + offset, instruction_size)
            )

    for rejection in rejected_decode:
        if module_id is None and rejection.get('module_id'):
            module_id = str(rejection['module_id'])
        evidence = rejection.get("entry_evidence")
        if not isinstance(evidence, dict):
            continue
        boundary = evidence.get("boundary") or {}
        section_index = _integer(boundary.get("section_index"))
        section_offset = _integer(boundary.get("section_offset"))
        size = _integer(boundary.get("size"))
        if (
            section_index not in sections
            or section_offset is None
            or size is None
            or size <= 0
        ):
            continue
        owner_id = str(
            rejection.get("function_id")
            or f"rejected:{section_index}:{section_offset}:{size}"
        )
        ownership = evidence.get("ownership") or {}
        group_id = str(ownership.get("group_id") or f"owner:{owner_id}")
        regions = evidence.get("regions")
        if not isinstance(regions, list) or not regions:
            regions = [
                {
                    "offset": 0,
                    "size": size,
                    "kind": "unexplained",
                    "evidence": str(
                        rejection.get("reason") or "rejected_candidate"
                    ),
                }
            ]
        _append_claims(
            claims[section_index],
            owner_id=owner_id,
            group_id=group_id,
            status="rejected",
            mode=(
                str(evidence.get("entry_mode"))
                if evidence.get("entry_mode") in {"arm", "thumb"}
                else None
            ),
            boundary_offset=section_offset,
            boundary_size=size,
            regions=regions,
        )

    if image is not None:
        for section_index, section in sorted(sections.items()):
            section_claims = claims.get(section_index, [])
            intervals = sorted(
                (int(item["start"]), int(item["end"]))
                for item in section_claims
            )
            merged: list[list[int]] = []
            for start, end in intervals:
                if merged and start <= merged[-1][1]:
                    merged[-1][1] = max(merged[-1][1], end)
                else:
                    merged.append([start, end])
            file_offset = int(section.get("file_offset", -1))
            section_size = int(section["size"])
            if file_offset < 0 or file_offset + section_size > len(image):
                continue
            section_bytes = image[file_offset:file_offset + section_size]
            owner_id = f"linker-alignment:{section_index}"
            group_id = f"linker-alignment-group:{section_index}"
            added = False
            for left, right in zip(merged, merged[1:]):
                gap_start, gap_end = left[1], right[0]
                if gap_start >= gap_end or gap_end - gap_start > 15:
                    continue
                raw = section_bytes[gap_start:gap_end]
                evidence = _interfunction_alignment_evidence(raw)
                if evidence is None:
                    continue
                section_claims.append(
                    {
                        "start": gap_start,
                        "end": gap_end,
                        "owner_id": owner_id,
                        "group_id": group_id,
                        "status": "accepted",
                        "kind": "padding",
                        "evidence": evidence,
                    }
                )
                added = True
            if added:
                groups[group_id] = {
                    "group_id": group_id,
                    "contract": "linker_interfunction_alignment",
                    "translated_once": True,
                    "owners": [owner_id],
                    "entries": [],
                }

    marked_data = marked_data_ranges(ELFFile(BytesIO(image))) if image is not None and image[:4] == b"\x7fELF" else {}
    section_records: list[dict[str, Any]] = []
    byte_counts: dict[str, int] = defaultdict(int)
    shared_groups: dict[str, dict[str, Any]] = {}
    for section_index, section in sorted(sections.items()):
        size = int(section["size"])
        if section.get("role") == "linker_plt":
            regions = [
                {
                    "offset": 0,
                    "size": size,
                    "classification": "linker_owned_code",
                    "source_kinds": ["code"],
                    "evidence": ["linker_plt_section"],
                    "owners": [],
                    "ownership_groups": [],
                }
            ]
        else:
            regions = _partition_section(
                size=size,
                claims=claims.get(section_index, []),
                shared_groups=shared_groups,
            )
            address = int(section.get("address", 0))
            if section_index in marked_data:
                regions = _classify_marked_data(
                    regions, [(start - address, end - address) for start, end in marked_data[section_index]]
                )
            if image is not None:
                regions = _classify_bounded_a32_gaps(
                    regions=regions,
                    claims=claims.get(section_index, []),
                    section_address=int(section.get("address", 0)),
                )
        counts: dict[str, int] = defaultdict(int)
        for region in regions:
            classification = str(region["classification"])
            count = int(region["size"])
            counts[classification] += count
            byte_counts[classification] += count
        section_records.append(
            {
                "section": section.get("name"),
                "section_index": section_index,
                "role": section.get("role"),
                "size": size,
                "counts": dict(sorted(counts.items())),
                "regions": regions,
            }
        )

    groups.update(shared_groups)
    body = {
        "schema_version": OWNERSHIP_SCHEMA_VERSION,
        "module_id": module_id,
        "sections": section_records,
        "ownership_groups": [groups[key] for key in sorted(groups)],
        "denominator": {
            "executable_bytes": sum(int(item["size"]) for item in section_records),
            "proved_instruction_count": len(instruction_locations),
            "byte_counts": dict(sorted(byte_counts.items())),
            "complete": not any(
                byte_counts.get(kind, 0)
                for kind in (
                    "ambiguous_bytes",
                    "deferred_unreachable_bytes",
                    "rejected_bytes",
                    "sr_unowned_a32_bytes",
                    "unowned_bytes",
                )
            ),
        },
        "policy": {
            "candidate_ranges_are_observations": True,
            "overlapping_bytes_are_counted_once": True,
            "accepted_exact_role_beats_rejected_interpretation": True,
            "reachable_code_beats_deferred_unreachable_overlap": True,
            "conflicting_accepted_roles_fail_closed": True,
            "shared_code_requires_one_native_lowering": True,
            "bounded_a32_ownerless_words_are_sr_unowned": True,
        },
    }
    return {**body, "ledger_id": stable_digest(body)}


def _interfunction_alignment_evidence(raw: bytes) -> str | None:
    """Recognize exact short linker fill between two candidate ranges."""

    if not raw or len(raw) % 2:
        return None
    if not any(raw):
        return "zero_linker_interfunction_alignment"
    for pattern, label in (
        (bytes.fromhex("c046"), "thumb_nop_linker_interfunction_alignment"),
        (bytes.fromhex("00bf"), "thumb_nop_linker_interfunction_alignment"),
        (bytes.fromhex("00f020e3"), "a32_nop_linker_interfunction_alignment"),
        (bytes.fromhex("0000a0e1"), "a32_nop_linker_interfunction_alignment"),
        # lld fills ARM executable gaps with its 0xd4d4d4d4 trap pattern.
        (bytes.fromhex("d4d4"), "lld_trap_linker_interfunction_alignment"),
    ):
        if len(raw) % len(pattern) == 0 and raw == pattern * (
            len(raw) // len(pattern)
        ):
            return label
    return None


def plan_native_ownership_lowering(
    ledger: dict[str, Any],
    functions: Iterable[dict[str, Any]],
    inventory: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Plan one native body for exact multi-entry and shared-suffix groups.

    This is deliberately narrower than arbitrary overlapping CFG composition.
    An interior entry must be an exact instruction boundary.  Shared code must
    be one contiguous suffix whose canonical owner starts at that suffix, while
    every other owner reaches it by one direct branch or exact fallthrough.
    Anything else remains an explicit ownership blocker.
    """

    packets = [item for item in functions if isinstance(item, dict)]
    by_id = {str(item["function_id"]): item for item in packets}
    locations: dict[tuple[int, int], list[str]] = defaultdict(list)
    ranges: dict[str, tuple[int, int, int]] = {}
    for packet in packets:
        function_id = str(packet["function_id"])
        boundary = packet.get("extraction_evidence", {}).get("boundary", {})
        section = _integer(boundary.get("section_index"))
        start = _integer(boundary.get("section_offset"))
        size = _integer(boundary.get("size"))
        if section is None or start is None or size is None or size <= 0:
            continue
        ranges[function_id] = (section, start, start + size)
        locations[(section, start)].append(function_id)

    function_plans: dict[str, dict[str, Any]] = {}
    group_plans: dict[str, dict[str, Any]] = {}
    for function_id, packet in sorted(by_id.items()):
        offsets = sorted(
            int(item["offset"])
            for item in packet.get("instructions", [])
            if isinstance(item, dict) and isinstance(item.get("offset"), int)
        )
        ownership = packet.get("extraction_evidence", {}).get("ownership", {})
        entries = ownership.get("entries", [])
        valid_entries: list[dict[str, Any]] = []
        invalid_entries: list[dict[str, Any]] = []
        for entry in entries if isinstance(entries, list) else []:
            if not isinstance(entry, dict):
                continue
            offset = _integer(entry.get("offset"))
            if (
                offset is None
                or offset not in offsets
                or entry.get("mode") not in {"arm", "thumb"}
                or not isinstance(entry.get("name"), str)
                or not entry.get("name")
            ):
                invalid_entries.append(dict(entry))
                continue
            record = dict(entry)
            record["native_kind"] = "primary" if offset == 0 else "internal_entry"
            valid_entries.append(record)
        function_plans[function_id] = {
            "function_id": function_id,
            "ownership_group_id": ownership.get("group_id"),
            "contract": str(ownership.get("contract") or "exclusive_function"),
            "credited_source_offsets": offsets,
            "source_calls": sorted(str(item) for item in packet.get("calls", [])),
            "source_globals": sorted(
                str(item) for item in packet.get("global_references", [])
            ),
            "native_entries": valid_entries,
            "invalid_entries": invalid_entries,
            "same_address_aliases": [],
            "stateful_entries": [],
        }

    alias_groups = _plan_same_address_aliases(
        inventory=inventory,
        packets=packets,
        function_plans=function_plans,
    )

    for group in ledger.get("ownership_groups", []):
        if not isinstance(group, dict):
            continue
        group_id = str(group.get("group_id") or "")
        contract = str(group.get("contract") or "")
        if contract == "multi_entry_group":
            owners = [str(item) for item in group.get("owners", [])]
            valid = bool(owners) and all(
                owner in function_plans
                and len(function_plans[owner]["native_entries"]) >= 2
                and not function_plans[owner]["invalid_entries"]
                for owner in owners
            )
            group_plans[group_id] = {
                "group_id": group_id,
                "contract": contract,
                "status": "planned_exact" if valid else "unresolved",
                "proof": "exact_instruction_boundary_entries_v1" if valid else None,
                "owners": owners,
            }

    shared_regions: dict[str, list[tuple[int, int, int]]] = defaultdict(list)
    for section in ledger.get("sections", []):
        if not isinstance(section, dict):
            continue
        section_index = _integer(section.get("section_index"))
        if section_index is None:
            continue
        for region in section.get("regions", []):
            if (
                isinstance(region, dict)
                and region.get("classification") == "proved_shared_tail"
            ):
                start = _integer(region.get("offset"))
                size = _integer(region.get("size"))
                groups = region.get("ownership_groups", [])
                if start is None or size is None or size <= 0 or len(groups) != 1:
                    continue
                shared_regions[str(groups[0])].append(
                    (section_index, start, start + size)
                )

    for group in ledger.get("ownership_groups", []):
        if not isinstance(group, dict) or group.get("contract") != "shared_tail":
            continue
        group_id = str(group.get("group_id") or "")
        owners = [str(item) for item in group.get("owners", [])]
        regions = shared_regions.get(group_id, [])
        plan: dict[str, Any] = {
            "group_id": group_id,
            "contract": "shared_tail",
            "status": "unresolved",
            "owners": owners,
        }
        if len(regions) != 1 or any(owner not in ranges for owner in owners):
            group_plans[group_id] = plan
            continue
        section_index, shared_start, shared_end = regions[0]
        canonical = [
            owner
            for owner in owners
            if ranges[owner] == (section_index, shared_start, shared_end)
        ]
        wrappers = [owner for owner in owners if owner not in canonical]
        if len(canonical) != 1 or not wrappers:
            group_plans[group_id] = plan
            continue
        canonical_id = canonical[0]
        canonical_symbol = str(by_id[canonical_id]["symbol"])
        wrapper_records: list[dict[str, Any]] = []
        valid = True
        for owner in wrappers:
            owner_section, owner_start, owner_end = ranges[owner]
            relative = shared_start - owner_start
            packet = by_id[owner]
            instructions = sorted(
                (
                    item
                    for item in packet.get("instructions", [])
                    if isinstance(item, dict)
                ),
                key=lambda item: int(item.get("offset", -1)),
            )
            offsets = {int(item.get("offset", -1)) for item in instructions}
            if (
                owner_section != section_index
                or owner_start >= shared_start
                or owner_end != shared_end
                or relative not in offsets
            ):
                valid = False
                break
            prefix = [item for item in instructions if int(item["offset"]) < relative]
            if not prefix:
                valid = False
                break
            last = prefix[-1]
            last_offset = int(last["offset"])
            last_end = last_offset + int(last.get("size", 0))
            target = _instruction_local_target(last)
            if str(last.get("mnemonic", "")).lower().replace(".w", "") == "b":
                if target is None or not relative <= target < shared_end - owner_start:
                    valid = False
                    break
                transfer_kind = (
                    "direct_branch" if target == relative else "stateful_direct_branch"
                )
                transfer_offset: int | None = last_offset
            elif last_end == relative and not _instruction_is_control(last):
                transfer_kind = "fallthrough"
                transfer_offset = None
            else:
                valid = False
                break
            target_symbol = canonical_symbol
            join: dict[str, Any] | None = None
            if transfer_kind == "stateful_direct_branch":
                canonical_target = int(target) - relative
                canonical_offsets = {
                    int(item.get("offset", -1))
                    for item in by_id[canonical_id].get("instructions", [])
                    if isinstance(item, dict)
                }
                live_in = _live_in_registers(
                    by_id[canonical_id], canonical_target
                )
                if (
                    canonical_target not in canonical_offsets
                    or live_in is None
                    or any(item not in _STATEFUL_NATIVE_REGISTERS for item in live_in)
                ):
                    valid = False
                    break
                join_symbol = "__armport_join_" + stable_digest(
                    {
                        "group_id": group_id,
                        "target_function_id": canonical_id,
                        "source_offset": canonical_target,
                        "live_in_registers": live_in,
                    }
                )[:20]
                join = {
                    "kind": "stateful_internal_join",
                    "name": join_symbol,
                    "source_offset": canonical_target,
                    "live_in_registers": live_in,
                    "native_registers": [
                        _STATEFUL_NATIVE_REGISTERS[item] for item in live_in
                    ],
                    "flags_live": False,
                    "proof": "cfg_live_in_and_exact_prefix_edge_v1",
                }
                canonical_plan = function_plans[canonical_id]
                if join not in canonical_plan["stateful_entries"]:
                    canonical_plan["stateful_entries"].append(join)
                    canonical_plan["stateful_entries"].sort(
                        key=lambda item: (int(item["source_offset"]), item["name"])
                    )
                target_symbol = join_symbol
            calls, globals_used = _packet_references_before(packet, relative)
            calls.add(target_symbol)
            record = {
                "function_id": owner,
                "shared_start_offset": relative,
                "target_function_id": canonical_id,
                "target_symbol": target_symbol,
                "transfer_kind": transfer_kind,
                "transfer_instruction_offset": transfer_offset,
                "source_target_offset": target,
                "proof": (
                    "contiguous_exact_shared_suffix_v1"
                    if transfer_kind != "stateful_direct_branch"
                    else "contiguous_exact_shared_suffix_stateful_join_v1"
                ),
                **({"incoming_state": join} if join is not None else {}),
            }
            wrapper_records.append(record)
            function_plan = function_plans[owner]
            function_plan["credited_source_offsets"] = [
                int(item["offset"]) for item in prefix
            ]
            function_plan["source_calls"] = sorted(calls)
            function_plan["source_globals"] = sorted(globals_used)
            function_plan["shared_tail_transfer"] = record
            for entry in function_plan["native_entries"]:
                entry_offset = int(entry["offset"])
                if entry_offset < relative:
                    continue
                canonical_offset = entry_offset - relative
                native_symbol = canonical_symbol
                if canonical_offset:
                    native_symbol = str(entry["name"])
                    mapped = {
                        **{
                            key: value
                            for key, value in entry.items()
                            if key not in {
                                "native_kind",
                                "native_symbol",
                                "target_function_id",
                            }
                        },
                        "offset": canonical_offset,
                        "kind": "shared_suffix_mapped_entry",
                        "native_kind": "internal_entry",
                        "source_owner_function_id": owner,
                        "source_owner_offset": entry_offset,
                        "proof": "identical_shared_suffix_instruction_boundary_v1",
                    }
                    canonical_entries = function_plans[canonical_id][
                        "native_entries"
                    ]
                    existing = [
                        item
                        for item in canonical_entries
                        if item.get("name") == mapped["name"]
                        or int(item.get("offset", -1)) == canonical_offset
                    ]
                    if existing and any(item != mapped for item in existing):
                        valid = False
                        break
                    if not existing:
                        canonical_entries.append(mapped)
                        canonical_entries.sort(
                            key=lambda item: (
                                int(item.get("offset", -1)),
                                str(item.get("name", "")),
                            )
                        )
                entry["native_kind"] = "external_owner"
                entry["native_symbol"] = native_symbol
                entry["target_function_id"] = canonical_id
                entry["target_source_offset"] = canonical_offset
                entry["proof"] = "identical_shared_suffix_instruction_boundary_v1"
            if not valid:
                break
        if valid:
            plan.update(
                {
                    "status": "planned_exact",
                    "proof": "one_canonical_owner_and_contiguous_suffix_v1",
                    "canonical_owner": canonical_id,
                    "canonical_symbol": canonical_symbol,
                    "section_index": section_index,
                    "section_offset": shared_start,
                    "size": shared_end - shared_start,
                    "wrappers": wrapper_records,
                    "stateful_joins": sorted(
                        (
                            dict(item["incoming_state"])
                            for item in wrapper_records
                            if isinstance(item.get("incoming_state"), dict)
                        ),
                        key=lambda item: (
                            int(item["source_offset"]), item["name"]
                        ),
                    ),
                }
            )
        group_plans[group_id] = plan

    body = {
        "schema_version": NATIVE_OWNERSHIP_PLAN_SCHEMA_VERSION,
        "ledger_id": ledger.get("ledger_id"),
        "groups": [group_plans[key] for key in sorted(group_plans)],
        "alias_groups": alias_groups,
        "functions": {key: function_plans[key] for key in sorted(function_plans)},
        "policy": {
            "instruction_boundary_entries_only": True,
            "shared_code_emitted_once": True,
            "shared_composition_shape": (
                "one_exact_contiguous_suffix_with_typed_stateful_joins"
            ),
            "same_address_aliases_share_one_exact_native_extent": True,
            "stateful_joins_are_not_abi_entries": True,
            "unresolved_overlap_fails_closed": True,
        },
    }
    return {**body, "plan_id": stable_digest(body)}


def _plan_same_address_aliases(
    *,
    inventory: dict[str, Any] | None,
    packets: list[dict[str, Any]],
    function_plans: dict[str, dict[str, Any]],
) -> list[dict[str, Any]]:
    """Bind exact public STT_FUNC aliases to one recovered packet extent."""

    if not isinstance(inventory, dict):
        return []
    sections = {
        int(item["index"]): item
        for item in inventory.get("sections", [])
        if isinstance(item, dict) and isinstance(item.get("index"), int)
    }
    packets_by_location: dict[tuple[int, int], list[dict[str, Any]]] = defaultdict(list)
    for packet in packets:
        boundary = packet.get("extraction_evidence", {}).get("boundary", {})
        section_index = _integer(boundary.get("section_index"))
        section_offset = _integer(boundary.get("section_offset"))
        if section_index is not None and section_offset is not None:
            packets_by_location[(section_index, section_offset)].append(packet)
    exports = {
        str(item.get("name", "")).split("@", 1)[0]: item
        for item in inventory.get("symbols", {}).get("exports", [])
        if isinstance(item, dict)
    }
    result: list[dict[str, Any]] = []
    for raw_group in inventory.get("symbols", {}).get("aliases", []):
        if not isinstance(raw_group, dict) or raw_group.get("type") != "STT_FUNC":
            continue
        names = sorted(
            {
                str(item).split("@", 1)[0]
                for item in raw_group.get("symbols", [])
                if isinstance(item, str) and _SYMBOL_NAME.fullmatch(item.split("@", 1)[0])
            }
        )
        section_name = str(raw_group.get("section", ""))
        section_candidates = [
            (index, item)
            for index, item in sections.items()
            if item.get("name") == section_name
        ]
        value = _integer(raw_group.get("value"))
        group: dict[str, Any] = {
            "kind": "same_address_function_aliases",
            "section": section_name,
            "value": value,
            "symbols": names,
            "status": "unresolved",
        }
        if len(names) < 2 or len(section_candidates) != 1 or value is None:
            result.append(group)
            continue
        section_index, section = section_candidates[0]
        address = _integer(section.get("address"))
        if address is None:
            result.append(group)
            continue
        owners = packets_by_location.get((section_index, value - address), [])
        if len(owners) != 1 or any(name not in exports for name in names):
            result.append(group)
            continue
        packet = owners[0]
        primary = str(packet.get("symbol", "")).split("@", 1)[0]
        if primary not in names:
            result.append(group)
            continue
        records: list[dict[str, Any]] = []
        valid = True
        for name in names:
            if name == primary:
                continue
            source = exports[name]
            if (
                source.get("type") != "STT_FUNC"
                or source.get("binding") not in {"STB_GLOBAL", "STB_WEAK"}
                or source.get("visibility")
                not in {"STV_DEFAULT", "STV_HIDDEN", "STV_PROTECTED"}
            ):
                valid = False
                break
            records.append(
                {
                    "name": name,
                    "binding": source.get("binding"),
                    "visibility": source.get("visibility"),
                    "source_section_index": section_index,
                    "source_value": value,
                    "proof": "same_section_value_and_stt_func_v1",
                }
            )
        if not valid:
            result.append(group)
            continue
        function_id = str(packet["function_id"])
        function_plans[function_id]["same_address_aliases"] = records
        group.update(
            {
                "status": "planned_exact",
                "proof": "same_section_value_and_one_native_extent_v1",
                "function_id": function_id,
                "primary_symbol": primary,
            }
        )
        result.append(group)
    return sorted(result, key=lambda item: (item["section"], item["value"] or -1, item["symbols"]))


def _live_in_registers(
    packet: dict[str, Any], target_offset: int
) -> list[str] | None:
    """Compute conservative ARM register live-ins for one recovered CFG node."""

    instructions = [
        item for item in packet.get("instructions", []) if isinstance(item, dict)
    ]
    by_offset = {int(item.get("offset", -1)): item for item in instructions}
    if len(by_offset) != len(instructions) or target_offset not in by_offset:
        return None
    offsets = sorted(by_offset)
    next_offset = {
        offset: (offsets[index + 1] if index + 1 < len(offsets) else None)
        for index, offset in enumerate(offsets)
    }
    successors: dict[int, set[int]] = {}
    for offset in offsets:
        instruction = by_offset[offset]
        mnemonic = str(instruction.get("mnemonic", "")).lower().replace(".w", "")
        operands = instruction.get("operands", [])
        local_target = None
        if isinstance(operands, list) and operands:
            label = operands[-1].get("label") if isinstance(operands[-1], dict) else None
            if isinstance(label, str) and label.startswith(".Lsrc_"):
                try:
                    local_target = int(label[6:], 16)
                except ValueError:
                    local_target = None
        values: set[int] = set()
        if mnemonic == "b":
            if local_target in by_offset:
                values.add(int(local_target))
        elif mnemonic.startswith("b") and mnemonic not in {"bl", "blx", "bx"}:
            if local_target in by_offset:
                values.add(int(local_target))
            if next_offset[offset] is not None:
                values.add(int(next_offset[offset]))
        elif mnemonic not in {"bx", "pop"} and next_offset[offset] is not None:
            values.add(int(next_offset[offset]))
        successors[offset] = values
    live_in = {offset: set() for offset in offsets}
    changed = True
    while changed:
        changed = False
        for offset in reversed(offsets):
            instruction = by_offset[offset]
            inferred_reads, inferred_writes = _operand_register_access(instruction)
            reads = {
                str(item).lower()
                for item in [
                    *instruction.get("registers_read", []),
                    *inferred_reads,
                ]
                if str(item).lower() in _STATEFUL_NATIVE_REGISTERS
            }
            writes = {
                str(item).lower()
                for item in [
                    *instruction.get("registers_written", []),
                    *inferred_writes,
                ]
                if str(item).lower() in _STATEFUL_NATIVE_REGISTERS
            }
            out = set().union(*(live_in[item] for item in successors[offset]))
            value = reads | (out - writes)
            if value != live_in[offset]:
                live_in[offset] = value
                changed = True
    return sorted(live_in[target_offset])


def _operand_register_access(
    instruction: dict[str, Any],
) -> tuple[set[str], set[str]]:
    """Fill Capstone access gaps conservatively for ownership liveness."""

    mnemonic = str(instruction.get("mnemonic", "")).lower().replace(".w", "")
    operands = [
        item for item in instruction.get("operands", []) if isinstance(item, dict)
    ]
    registers: list[set[str]] = []
    for operand in operands:
        values: set[str] = set()
        if operand.get("type") == "register" and isinstance(operand.get("name"), str):
            values.add(str(operand["name"]).lower())
            if isinstance(operand.get("shift_register"), str):
                values.add(str(operand["shift_register"]).lower())
        elif operand.get("type") == "memory":
            values.update(
                str(operand[key]).lower()
                for key in ("base", "index")
                if isinstance(operand.get(key), str)
            )
        registers.append(values)
    all_registers = set().union(*registers) if registers else set()
    non_writing = (
        _instruction_is_control(instruction)
        or mnemonic.startswith(("cmp", "cmn", "tst", "teq"))
        or mnemonic.startswith(("str", "push"))
    )
    if non_writing or not registers:
        return all_registers, set()
    writes = set(registers[0])
    reads = set().union(*registers[1:]) if len(registers) > 1 else set()
    if mnemonic.startswith("pop"):
        return set(), all_registers
    if mnemonic.startswith("ldr") and len(registers) > 1:
        return reads, writes
    return reads, writes


def ownership_blockers(
    ledger: dict[str, Any],
    native_plan: dict[str, Any] | None = None,
) -> list[dict[str, Any]]:
    """Return exact module blockers implied by an ownership ledger."""

    blockers: list[dict[str, Any]] = []
    codes = {
        "ambiguous_bytes": (
            "EXECUTABLE_OWNERSHIP_AMBIGUOUS",
            "executable bytes have conflicting accepted roles",
        ),
        "deferred_unreachable_bytes": (
            "EXECUTABLE_OWNERSHIP_DEFERRED",
            "entry-less bytes outside every reachable decoded path are deferred",
        ),
        "rejected_bytes": (
            "EXECUTABLE_OWNERSHIP_REJECTED",
            "executable bytes are covered only by a rejected candidate",
        ),
        "unowned_bytes": (
            "EXECUTABLE_COVERAGE_INCOMPLETE",
            "executable bytes have no exact owner",
        ),
        "sr_unowned_a32_bytes": (
            "EXECUTABLE_OWNERSHIP_SR_UNOWNED",
            "aligned A32 executable bytes have no function owner and trap",
        ),
    }
    aggregates: dict[tuple[str, str], list[dict[str, int]]] = defaultdict(list)
    for section in ledger.get("sections", []):
        for region in section.get("regions", []):
            classification = str(region.get("classification"))
            if classification not in codes:
                continue
            aggregates[(str(section.get("section")), classification)].append(
                {
                    "offset": int(region["offset"]),
                    "size": int(region["size"]),
                }
            )
    for (section, classification), ranges in sorted(aggregates.items()):
        code, message = codes[classification]
        blockers.append(
            {
                "code": code,
                "message": message,
                "section": section,
                "range_count": len(ranges),
                "total_size": sum(item["size"] for item in ranges),
                "ranges": ranges[:32],
                "ranges_truncated": len(ranges) > 32,
            }
        )
    native_body = {
        key: value for key, value in (native_plan or {}).items() if key != "plan_id"
    }
    native_plan_valid = bool(
        native_plan
        and native_plan.get("schema_version")
        == NATIVE_OWNERSHIP_PLAN_SCHEMA_VERSION
        and native_plan.get("ledger_id") == ledger.get("ledger_id")
        and native_plan.get("plan_id") == stable_digest(native_body)
    )
    planned_groups = {
        str(item.get("group_id"))
        for item in (native_plan or {}).get("groups", [])
        if native_plan_valid
        and isinstance(item, dict)
        and item.get("status") == "planned_exact"
    }
    for group in ledger.get("ownership_groups", []):
        contract = group.get("contract")
        if contract == "multi_entry_group":
            if str(group.get("group_id")) in planned_groups:
                continue
            blockers.append(
                {
                    "code": "MULTI_ENTRY_NATIVE_CONTRACT_UNLOWERED",
                    "message": (
                        "a recovered multi-entry group still needs native entry "
                        "labels and per-entry ABI verification"
                    ),
                    "group_id": group.get("group_id"),
                    "owners": list(group.get("owners") or []),
                }
            )
            continue
        if contract != "shared_tail":
            continue
        if str(group.get("group_id")) in planned_groups:
            continue
        blockers.append(
            {
                "code": "SHARED_EXECUTABLE_TAIL_UNLOWERED",
                "message": (
                    "shared executable bytes require one native body and "
                    "compatible incoming-state contracts"
                ),
                "group_id": group.get("group_id"),
                "owners": list(group.get("owners") or []),
            }
        )
    return blockers


def _instruction_local_target(instruction: dict[str, Any]) -> int | None:
    operands = instruction.get("operands", [])
    if not isinstance(operands, list) or not operands:
        return None
    label = operands[-1].get("label") if isinstance(operands[-1], dict) else None
    if not isinstance(label, str) or not label.startswith(".Lsrc_"):
        return None
    try:
        return int(label.removeprefix(".Lsrc_"), 16)
    except ValueError:
        return None


def _instruction_is_control(instruction: dict[str, Any]) -> bool:
    mnemonic = str(instruction.get("mnemonic", "")).lower().replace(".w", "")
    return mnemonic in {"b", "bl", "blx", "bx", "cbz", "cbnz", "pop"} or (
        mnemonic.startswith("b") and len(mnemonic) in {3, 4}
    )


def _packet_references_before(
    packet: dict[str, Any], end_offset: int
) -> tuple[set[str], set[str]]:
    expected_calls = {str(item) for item in packet.get("calls", [])}
    expected_globals = {str(item) for item in packet.get("global_references", [])}
    calls: set[str] = set()
    globals_used: set[str] = set()
    for instruction in packet.get("instructions", []):
        if not isinstance(instruction, dict) or int(instruction.get("offset", -1)) >= end_offset:
            continue
        relocation = instruction.get("relocation")
        if isinstance(relocation, str) and relocation in expected_globals:
            globals_used.add(relocation)
        operands = instruction.get("operands", [])
        label = (
            operands[-1].get("label")
            if isinstance(operands, list) and operands and isinstance(operands[-1], dict)
            else None
        )
        if isinstance(label, str) and label in expected_calls:
            calls.add(label)
    for reference in packet.get("extraction_evidence", {}).get(
        "pic_global_references", []
    ):
        if (
            isinstance(reference, dict)
            and int(reference.get("consumer_instruction_offset", end_offset)) < end_offset
            and str(reference.get("symbol")) in expected_globals
        ):
            globals_used.add(str(reference["symbol"]))
    return calls, globals_used


def _append_claims(
    destination: list[dict[str, Any]],
    *,
    owner_id: str,
    group_id: str,
    status: str,
    mode: str | None,
    boundary_offset: int,
    boundary_size: int,
    regions: list[Any],
) -> None:
    for region in regions:
        if not isinstance(region, dict):
            continue
        relative = _integer(region.get("offset"))
        size = _integer(region.get("size"))
        if relative is None or size is None or size <= 0:
            continue
        start = boundary_offset + relative
        end = start + size
        if relative < 0 or relative + size > boundary_size:
            continue
        destination.append(
            {
                "start": start,
                "end": end,
                "owner_id": owner_id,
                "group_id": group_id,
                "status": status,
                "mode": mode,
                "kind": str(region.get("kind") or "unexplained"),
                "evidence": str(region.get("evidence") or "unspecified"),
            }
        )


def _partition_section(
    *,
    size: int,
    claims: list[dict[str, Any]],
    shared_groups: dict[str, dict[str, Any]],
) -> list[dict[str, Any]]:
    bounded = [
        item
        for item in claims
        if 0 <= int(item["start"]) < int(item["end"]) <= size
    ]
    events = defaultdict(list)
    for ordinal, item in enumerate(bounded):
        events[int(item['start'])].append((ordinal, True))
        events[int(item['end'])].append((ordinal, False))
    ordered = sorted({0, size, *events})
    regions: list[dict[str, Any]] = []
    active_claims = {}
    for start, end in zip(ordered, ordered[1:]):
        for ordinal, opening in events.get(start, ()):
            if opening:
                active_claims[ordinal] = bounded[ordinal]
            else:
                del active_claims[ordinal]
        active = list(active_claims.values())
        accepted = [item for item in active if item["status"] == "accepted"]
        rejected = [item for item in active if item["status"] == "rejected"]
        owners = sorted({str(item["owner_id"]) for item in accepted})
        owner_groups = sorted({str(item["group_id"]) for item in accepted})
        kinds = sorted({str(item["kind"]) for item in accepted})
        if kinds == ["code", "deferred_unreachable"]:
            # Reachability is positive ownership evidence; a deferred claim is
            # only the absence of an entry in another coarse discovery extent.
            # Genuine code/data and code/padding conflicts still fail closed.
            accepted = [item for item in accepted if item["kind"] == "code"]
            owners = sorted({str(item["owner_id"]) for item in accepted})
            owner_groups = sorted({str(item["group_id"]) for item in accepted})
            kinds = ["code"]
        if not active:
            classification = "unowned_bytes"
        elif not accepted:
            classification = "rejected_bytes"
            kinds = sorted({str(item["kind"]) for item in rejected})
        elif len(kinds) != 1:
            classification = "ambiguous_bytes"
        elif kinds[0] == "code" and len(owner_groups) > 1:
            classification = "proved_shared_tail"
            shared_id = "shared-tail-" + stable_digest(
                {"owners": owners, "groups": owner_groups}
            )[:20]
            shared_groups[shared_id] = {
                "group_id": shared_id,
                "contract": "shared_tail",
                "translated_once": True,
                "owners": owners,
                "member_groups": owner_groups,
                "entries": [],
            }
            owner_groups = [shared_id]
        else:
            classification = {
                "code": "proved_instruction_bytes",
                "data": "proved_embedded_data",
                "deferred_unreachable": "deferred_unreachable_bytes",
                "padding": "proved_alignment",
            }.get(kinds[0], "ambiguous_bytes")
        record = {
            "offset": start,
            "size": end - start,
            "classification": classification,
            "source_kinds": kinds,
            "evidence": sorted(
                {
                    str(item["evidence"])
                    for item in active
                    if item["status"] == (
                        "accepted" if accepted else "rejected"
                    )
                }
            ),
            "owners": owners,
            "ownership_groups": owner_groups,
        }
        if regions and _merge_key(regions[-1]) == _merge_key(record):
            regions[-1]["size"] = int(regions[-1]["size"]) + end - start
        else:
            regions.append(record)
    return regions


def _classify_marked_data(
    regions: list[dict[str, Any]], marked: list[tuple[int, int]]
) -> list[dict[str, Any]]:
    """Name the unclaimed bytes that the library's own symbols call data.

    Tables kept beside the code, like those of ahead-of-time compiled C#,
    belong to no function and must not be translated as leftover code.
    """

    starts = [start for start, _ in marked]
    result: list[dict[str, Any]] = []
    for region in regions:
        if region["classification"] != "unowned_bytes":
            result.append(region)
            continue
        cursor = int(region["offset"])
        limit = cursor + int(region["size"])
        for start, end in marked[max(0, bisect_right(starts, cursor) - 1):]:
            if start >= limit:
                break
            start, end = max(start, cursor), min(end, limit)
            if start >= end:
                continue
            if start > cursor:
                result.append({**region, "offset": cursor, "size": start - cursor})
            result.append({
                **region, "offset": start, "size": end - start, "classification": "proved_embedded_data",
                "source_kinds": ["data"], "evidence": ["mapping_symbol"],
            })
            cursor = end
        if cursor < limit:
            result.append({**region, "offset": cursor, "size": limit - cursor})
    return result


def _classify_bounded_a32_gaps(
    *,
    regions: list[dict[str, Any]],
    claims: list[dict[str, Any]],
    section_address: int,
) -> list[dict[str, Any]]:
    """Name ownerless aligned words bracketed by proved A32 extents.

    This does not invent a function or translation owner.  It merely replaces
    an unclassified hole with the explicit SR_UNOWNED structural class used by
    the module lookup.  Both adjacent claims must be accepted ARM-mode ranges;
    mixed state, edge gaps, and misalignment stay unowned.
    """

    accepted_starts = defaultdict(list)
    accepted_ends = defaultdict(list)
    for claim in claims:
        if claim.get('status') == 'accepted':
            accepted_starts[int(claim['start'])].append(claim)
            accepted_ends[int(claim['end'])].append(claim)
    result: list[dict[str, Any]] = []
    for region in regions:
        if region.get("classification") != "unowned_bytes":
            result.append(region)
            continue
        start = int(region["offset"])
        end = start + int(region["size"])
        left = accepted_ends.get(start, ())
        right = accepted_starts.get(end, ())
        if (
            not left
            or not right
            or {item.get("mode") for item in [*left, *right]} != {"arm"}
            or (section_address + start) % 4
            or (end - start) % 4
        ):
            result.append(region)
            continue
        result.append(
            {
                **region,
                "classification": "sr_unowned_a32_bytes",
                "source_kinds": ["a32_fallback"],
                "evidence": ["bounded_between_proved_a32_extents"],
            }
        )
    return result


def _merge_key(region: dict[str, Any]) -> tuple[Any, ...]:
    return (
        region.get("classification"),
        tuple(region.get("source_kinds") or []),
        tuple(region.get("evidence") or []),
        tuple(region.get("owners") or []),
        tuple(region.get("ownership_groups") or []),
    )


def _integer(value: Any) -> int | None:
    try:
        return int(value)
    except (TypeError, ValueError):
        return None


def _module_id(
    functions: Iterable[dict[str, Any]],
    rejected_decode: Iterable[dict[str, Any]],
) -> str | None:
    for collection in (functions, rejected_decode):
        for item in collection:
            if item.get("module_id"):
                return str(item["module_id"])
    return None

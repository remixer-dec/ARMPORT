"""Independent ISA-state validation and decoder contracts for extraction."""

from __future__ import annotations

import hashlib
from functools import cache
from typing import Any

from .errors import InputError
from .extract_elf import _mapping_kind_at
from .extract_models import _IsaStateProof, _Mapping, _Symbol
from .io import stable_digest


def _validate_external_isa_state_evidence(
    *,
    elf: Any,
    module_hash: str,
    evidence: dict[str, Any] | None,
) -> dict[tuple[int, int], _IsaStateProof]:
    """Validate an optional external state contract before it reaches decoding."""

    if evidence is None:
        return {}
    if not isinstance(evidence, dict):
        raise InputError("MPROJ_ISA_STATE_CONTRACT: evidence is not an object")
    body = {key: value for key, value in evidence.items() if key != "evidence_id"}
    if (
        evidence.get("schema_version") != 1
        or evidence.get("method") != "hash_bound_mproj_guest_pc_isa_state_v1"
        or evidence.get("status") != "validated"
        or evidence.get("evidence_id") != stable_digest(body)
    ):
        raise InputError("MPROJ_ISA_STATE_CONTRACT: identity or schema mismatch")
    source = evidence.get("source")
    cache = evidence.get("cache")
    coverage = evidence.get("coverage")
    policy = evidence.get("policy")
    if (
        not isinstance(source, dict)
        or source.get("sha256") != module_hash
        or not isinstance(cache, dict)
        or not isinstance(cache.get("sha256"), str)
        or len(str(cache["sha256"])) != 64
        or not isinstance(coverage, dict)
        or coverage.get("all_active_fragments_accounted") is not True
        or not isinstance(policy, dict)
        or policy.get("seeds_function_boundaries") is not False
        or policy.get("requires_existing_exact_entry") is not True
        or policy.get("successful_source_decode_is_not_state_evidence") is not True
        or policy.get("cache_aarch64_code_is_not_state_evidence") is not True
        or policy.get("futures_are_not_state_evidence") is not True
    ):
        raise InputError("MPROJ_ISA_STATE_CONTRACT: source or policy mismatch")
    try:
        mapping_bias = int(source["mapping_bias"])
    except (KeyError, TypeError, ValueError) as error:
        raise InputError("MPROJ_ISA_STATE_CONTRACT: invalid mapping bias") from error

    entries = evidence.get("entries")
    rejected_entries = evidence.get("rejected_entries")
    if not isinstance(entries, list) or not isinstance(rejected_entries, list):
        raise InputError("MPROJ_ISA_STATE_CONTRACT: entries are not a list")
    result: dict[tuple[int, int], _IsaStateProof] = {}
    admitted_fragment_indices: list[int] = []
    for raw in entries:
        if not isinstance(raw, dict):
            raise InputError("MPROJ_ISA_STATE_ENTRY: entry is not an object")
        entry_body = {key: value for key, value in raw.items() if key != "entry_digest"}
        try:
            section_index = int(raw["section_index"])
            section_offset = int(raw["section_offset"])
            mode = str(raw["mode"])
            guest_ids = tuple(str(item) for item in raw["guest_ids"])
            fragment_indices = tuple(int(item) for item in raw["fragment_indices"])
            bindings_indices = tuple(int(item) for item in raw["bindings_indices"])
        except (KeyError, TypeError, ValueError) as error:
            raise InputError("MPROJ_ISA_STATE_ENTRY: malformed exact entry") from error
        if (
            raw.get("method") != "hash_bound_mproj_guest_pc_v1"
            or raw.get("entry_digest") != stable_digest(entry_body)
            or raw.get("source_sha256") != module_hash
            or raw.get("cache_sha256") != cache.get("sha256")
            or raw.get("boundary_contract")
            != "existing_exact_extraction_entry_required"
            or raw.get("futures_are_not_state_evidence") is not True
            or mode not in {"arm", "thumb"}
            or not guest_ids
            or not fragment_indices
            or not bindings_indices
            or list(guest_ids) != sorted(guest_ids)
            or list(fragment_indices) != sorted(set(fragment_indices))
            or list(bindings_indices) != sorted(set(bindings_indices))
        ):
            raise InputError("MPROJ_ISA_STATE_ENTRY: proof identity mismatch")
        section = elf.get_section(section_index)
        if (
            section is None
            or section.name != raw.get("section")
            or not int(section["sh_flags"]) & 0x4
            or section_offset < 0
            or section_offset >= int(section["sh_size"])
        ):
            raise InputError("MPROJ_ISA_STATE_ENTRY: executable section mismatch")
        alignment = 2 if mode == "thumb" else 4
        source_address = int(section["sh_addr"]) + section_offset
        if source_address % alignment:
            raise InputError("MPROJ_ISA_STATE_ENTRY: source alignment mismatch")
        expected_guest_address = mapping_bias + source_address
        try:
            decoded_guest_ids = [int(item, 0) for item in guest_ids]
        except ValueError as error:
            raise InputError("MPROJ_ISA_STATE_ENTRY: invalid guest ID") from error
        if any(
            (guest_id & ~1) != expected_guest_address
            or ("thumb" if guest_id & 1 else "arm") != mode
            for guest_id in decoded_guest_ids
        ):
            raise InputError("MPROJ_ISA_STATE_ENTRY: guest PC disagrees with section state")
        key = (section_index, section_offset)
        if key in result:
            raise InputError("MPROJ_ISA_STATE_ENTRY: duplicate section/offset proof")
        result[key] = _IsaStateProof(
            method="hash_bound_mproj_guest_pc_v1",
            mode=mode,
            section_index=section_index,
            section_offset=section_offset,
            source_sha256=module_hash,
            cache_sha256=str(cache["sha256"]),
            evidence_id=str(evidence["evidence_id"]),
            entry_digest=str(raw["entry_digest"]),
            guest_ids=guest_ids,
            fragment_indices=fragment_indices,
            bindings_indices=bindings_indices,
        )
        admitted_fragment_indices.extend(fragment_indices)

    rejected_fragment_indices: list[int] = []
    for raw in rejected_entries:
        if not isinstance(raw, dict) or not isinstance(raw.get("reason_code"), str):
            raise InputError("MPROJ_ISA_STATE_CONTRACT: malformed rejected entry")
        raw_indices = raw.get("fragment_indices")
        if raw_indices is None:
            raw_indices = [raw.get("fragment_index")]
        if not isinstance(raw_indices, list):
            raise InputError("MPROJ_ISA_STATE_CONTRACT: malformed rejected indices")
        try:
            parsed_indices = [int(item) for item in raw_indices]
        except (TypeError, ValueError) as error:
            raise InputError(
                "MPROJ_ISA_STATE_CONTRACT: malformed rejected indices"
            ) from error
        if not parsed_indices or parsed_indices != sorted(set(parsed_indices)):
            raise InputError("MPROJ_ISA_STATE_CONTRACT: malformed rejected indices")
        rejected_fragment_indices.extend(parsed_indices)

    accounted_fragment_indices = sorted(
        [*admitted_fragment_indices, *rejected_fragment_indices]
    )
    try:
        active_count = int(coverage["active_fragment_records"])
        admitted_count = int(coverage["admitted_state_fragment_records"])
        rejected_count = int(coverage["rejected_state_fragment_records"])
        accounted_count = int(coverage["accounted_fragment_records"])
        state_entries = int(coverage["state_entries"])
        rejected_state_entries = int(coverage["rejected_state_entries"])
        futures_excluded = int(coverage["futures_excluded_by_policy"])
    except (KeyError, TypeError, ValueError) as error:
        raise InputError("MPROJ_ISA_STATE_CONTRACT: malformed coverage") from error
    if (
        len(accounted_fragment_indices) != len(set(accounted_fragment_indices))
        or active_count != len(accounted_fragment_indices)
        or admitted_count != len(admitted_fragment_indices)
        or rejected_count != len(rejected_fragment_indices)
        or accounted_count != len(accounted_fragment_indices)
        or state_entries != len(entries)
        or rejected_state_entries != len(rejected_entries)
        or futures_excluded != int(cache.get("futures_excluded", -1))
        or coverage.get("active_fragment_indices_digest")
        != stable_digest(accounted_fragment_indices)
        or coverage.get("accounted_fragment_indices_digest")
        != stable_digest(accounted_fragment_indices)
    ):
        raise InputError("MPROJ_ISA_STATE_CONTRACT: coverage does not reconcile")
    return result


def _mode_evidence_sources(
    *,
    address: int,
    identity_source: str,
    seed_sources: tuple[str, ...],
    mappings: list[_Mapping],
    isa_state_proofs: tuple[_IsaStateProof, ...] = (),
) -> list[str]:
    sources: set[str] = set()
    if identity_source == "symbol" or any(s in seed_sources for s in ('zero_sized_symbol', 'sized_symbol_entry')):
        sources.add("elf_stt_func_low_bit")
    mapping_kind = _mapping_kind_at(mappings, address)
    if mapping_kind in {"a", "t"}:
        sources.add("elf_mapping_symbol_span")
    for source in seed_sources:
        if source.startswith(("initializer_relocation:", "relocated_code_pointer:")):
            sources.add("relocated_pointer_low_bit")
        elif source in {
            "direct_call",
            "direct_branch_state",
            "a32_mov_lr_pc_direct_call",
            "a32_pc_to_lr_direct_call",
            "abi_transparent_direct_tail",
            "balanced_aapcs_direct_tail",
        }:
            sources.add("direct_interworking_edge")
        elif source == "a32_state_preserving_branch_stub":
            sources.add("state_preserving_direct_branch_stub")
        elif source == "arm_only_build_attributes":
            sources.add("arm_only_build_attributes")
        elif source == "pc_relative_control_target_consensus":
            sources.add("pc_relative_control_target_consensus")
        elif source == "ehabi_thumb_frame_correspondence":
            sources.add("ehabi_thumb_frame_correspondence")
        elif source == "ehabi_a32_frame_correspondence":
            sources.add("ehabi_a32_frame_correspondence")
        elif source == "ehabi_a32_stack_frame_correspondence":
            sources.add("ehabi_a32_stack_frame_correspondence")
        elif source == "ehabi_a32_leaf_correspondence":
            sources.add("ehabi_a32_leaf_correspondence")
        elif source == "a32_pc_relative_literal_tail_stub":
            sources.add("a32_pc_relative_literal_tail_stub")
        elif source == "arm_exidx_relocated_symbol":
            sources.add("ehabi_relocation_symbol_low_bit")
        elif source == "arm_exidx":
            # Linked PREL31 entries establish a boundary, but do not carry
            # ARM/Thumb state.  A known state here came from another source.
            sources.add("ehabi_boundary_only")
        elif source in ("pc_relative_thumb_code_pointer", "pc_relative_a32_code_pointer",
                        "got_relative_a32_code_pointer"):
            sources.add("pc_relative_code_pointer_low_bit")
        elif source == "native_activity_callback_pointer":
            sources.add("native_activity_callback_pointer_low_bit")
    if any(
        proof.method == "hash_bound_mproj_guest_pc_v1"
        for proof in isa_state_proofs
    ):
        sources.add("hash_bound_mproj_guest_pc")
    if any(proof.method == "runtime_object_link_replay_v1" for proof in isa_state_proofs):
        sources.add("runtime_object_link_replay")
    if any(
        proof.method == "runtime_object_unwind_correspondence_v1"
        for proof in isa_state_proofs
    ):
        sources.add("runtime_object_unwind_correspondence")
    return sorted(sources)


def _entry_mode_proof(
    symbol: _Symbol, mappings: list[_Mapping]
) -> dict[str, Any]:
    entries = [
        {
            "name": symbol.name,
            "offset": 0,
            "mode": (
                "thumb" if symbol.thumb else "arm"
            ) if symbol.thumb is not None else "unknown",
            "sources": _mode_evidence_sources(
                address=symbol.address,
                identity_source=symbol.identity_source,
                seed_sources=symbol.seed_sources,
                mappings=mappings,
                isa_state_proofs=symbol.isa_state_proofs,
            ),
            "state_proofs": [
                proof.to_dict() for proof in symbol.isa_state_proofs
            ],
        },
        *[
            {
                "name": entry.name,
                "offset": entry.address - symbol.address,
                "mode": (
                    "thumb" if entry.thumb else "arm"
                ) if entry.thumb is not None else "unknown",
                "sources": _mode_evidence_sources(
                    address=entry.address,
                    identity_source=(
                        "symbol" if "zero_sized_symbol" in entry.seed_sources else "hidden"
                    ),
                    seed_sources=entry.seed_sources,
                    mappings=mappings,
                    isa_state_proofs=entry.isa_state_proofs,
                ),
                "state_proofs": [
                    proof.to_dict() for proof in entry.isa_state_proofs
                ],
            }
            for entry in symbol.alternate_entries
        ],
    ]
    independent_sources = {
        "elf_stt_func_low_bit",
        "elf_mapping_symbol_span",
        "relocated_pointer_low_bit",
        "direct_interworking_edge",
        "ehabi_relocation_symbol_low_bit",
        "hash_bound_mproj_guest_pc",
        "pc_relative_code_pointer_low_bit",
        "native_activity_callback_pointer_low_bit",
        "runtime_object_link_replay",
        "runtime_object_unwind_correspondence",
        "state_preserving_direct_branch_stub",
        "pc_relative_control_target_consensus",
        "ehabi_thumb_frame_correspondence",
        "ehabi_a32_frame_correspondence",
        "ehabi_a32_stack_frame_correspondence",
        "ehabi_a32_leaf_correspondence",
        "a32_pc_relative_literal_tail_stub",
        "arm_only_build_attributes",
    }
    selected = (
        entries[0]["mode"]
        if all(item["mode"] == entries[0]["mode"] for item in entries)
        and entries[0]["mode"] in {"arm", "thumb"}
        and all(independent_sources & set(item["sources"]) for item in entries)
        else None
    )
    return {
        "method": "independent_isa_state_evidence_v3",
        "selected_mode": selected,
        "decoder_used_to_choose_mode": False,
        "entries": entries,
    }


def _decoder_contract(
    *,
    symbol: _Symbol,
    mappings: list[_Mapping],
    architecture: dict[str, Any] | None,
    selected_mode: str | None,
    capstone_features: list[str],
    admitted: bool,
) -> dict[str, Any]:
    entry_proof = _entry_mode_proof(symbol, mappings)
    return {
        "schema_version": 3,
        "backend": "capstone",
        "operand_serialization": "stable_structural_v1",
        "architecture": architecture or {
            "machine": "EM_ARM",
            "elf_class": 32,
            "endianness": "little",
            "attribute_source": "not_supplied",
            "attributes": {},
        },
        "isa_state": selected_mode or "unknown",
        "capstone_mode_features": sorted(capstone_features),
        "endianness": "little",
        "decode_start_section_offset": symbol.section_offset,
        "required_entry_alignment": (
            2 if selected_mode == "thumb" else 4 if selected_mode == "arm" else None
        ),
        "entry_mode_proof": entry_proof,
        "code_evidence": {
            "section_index": symbol.section_index,
            "executable_section_required": True,
            "boundary_source": symbol.boundary_source,
            "seed_sources": list(symbol.seed_sources),
            "mapping_symbols_partition_data": True,
        },
        "control_flow_policy": "recursive_descent_from_proven_entries_v3",
        "linear_sweep": False,
        "skipdata": False,
        "successful_decode_is_not_state_evidence": True,
        "admitted": admitted,
    }


def _candidate_entry_evidence(symbol: _Symbol) -> dict[str, Any]:
    boundary = {
        "source": symbol.boundary_source,
        "section_index": symbol.section_index,
        "size": symbol.size,
    }
    if symbol.section_offset is not None:
        boundary["section_offset"] = symbol.section_offset
    return {
        "identity": {
            "kind": symbol.identity_source,
            "seed_sources": list(symbol.seed_sources),
            "seeds": [
                {
                    "source": source,
                    "confidence": _seed_confidence(source),
                }
                for source in symbol.seed_sources
            ],
        },
        "boundary": boundary,
        "entry_mode": (
            "thumb" if symbol.thumb else "arm"
        ) if symbol.thumb is not None else "unknown",
        "ownership": _candidate_ownership_contract(symbol),
        "state_conflicts": list(symbol.state_conflicts),
    }


def _candidate_ownership_contract(symbol: _Symbol) -> dict[str, Any]:
    section_offset = symbol.section_offset
    if section_offset is None:
        section_offset = 0
    entries = [
        {
            "name": symbol.name,
            "offset": 0,
            "mode": (
                "thumb" if symbol.thumb else "arm"
            ) if symbol.thumb is not None else "unknown",
            "kind": "primary_function_entry",
            "exported": symbol.exported,
            "seed_sources": list(symbol.seed_sources),
            "isa_state_proofs": [
                proof.to_dict() for proof in symbol.isa_state_proofs
            ],
        },
        *[
            {
                "name": entry.name,
                "offset": entry.address - symbol.address,
                "mode": (
                    "thumb" if entry.thumb else "arm"
                ) if entry.thumb is not None else "unknown",
                "kind": entry.kind,
                "exported": entry.exported,
                "seed_sources": list(entry.seed_sources),
                "isa_state_proofs": [
                    proof.to_dict() for proof in entry.isa_state_proofs
                ],
            }
            for entry in symbol.alternate_entries
        ],
    ]
    identity = (
        f"{symbol.section_index}:{section_offset}:{symbol.size}:"
        + ",".join(
            (
                f"{item['offset']}:{item['mode']}:{item['name']}:"
                + "+".join(
                    str(proof.get("entry_digest") or proof.get("archive_sha256", ""))
                    for proof in item["isa_state_proofs"]
                )
            )
            for item in entries
        )
    )
    return {
        "contract": (
            "multi_entry_group" if symbol.alternate_entries else "exclusive_function"
        ),
        "group_id": "exec-group-" + hashlib.sha256(
            identity.encode("utf-8")
        ).hexdigest()[:20],
        "translated_once": True,
        "entry_count": len(entries),
        "entries": entries,
    }


def _seed_confidence(source: str) -> str:
    if source.startswith(("initializer_relocation:", "relocated_code_pointer:")):
        return "exact_elf_relocation"
    if source.startswith("arm_exidx"):
        return "exact_ehabi_entry"
    if source == "direct_call":
        return "exact_direct_control_edge"
    if source == "abi_transparent_direct_tail":
        return "exact_aapcs_tail_edge"
    if source == "balanced_aapcs_direct_tail":
        return "exact_aapcs_tail_edge"
    if source in {"a32_mov_lr_pc_direct_call", "a32_pc_to_lr_direct_call"}:
        return "exact_legacy_direct_call_edge"
    if source == "pc_relative_thumb_code_pointer":
        return "exact_pc_relative_thumb_code_pointer"
    if source in {"symbol", "zero_sized_symbol", "sized_symbol_entry"}:
        return "exact_symbol_table_entry"
    return "exact_structural_evidence"


def starts_a32_function(word: int) -> bool:
    """Whether an A32 word saves the return address or frame pointer on entry.

    PUSH {..., lr}, STR lr, [sp, #-4]! and STR fp, [sp, #-4]!.
    """

    return word & 0xFFFFC000 == 0xE92D4000 or word in (0xE52DE004, 0xE52DB004)

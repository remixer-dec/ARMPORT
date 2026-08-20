"""Producer-neutral structural IR for Mproj fragment and Future records."""

from __future__ import annotations

import hashlib
import heapq
from bisect import bisect_left
from collections.abc import Iterable
from dataclasses import dataclass
from enum import Enum
from pathlib import Path
from typing import Any

from .io import (
    read_json,
    read_jsonl,
    sha256_file,
    stable_digest,
    write_gzip_jsonl,
    write_json,
)
from .mproj_bridge import (
    MprojCache,
    MprojCacheError,
    _source_instruction_mappings,
    _validate_cache_source_identity,
)
from .mproj_dispatcher import MprojDispatchKey, MprojIsaState
from .mproj_verification_ir import (
    MPROJ_VERIFICATION_IR_SCHEMA_VERSION,
    MPROJ_VERIFICATION_IR_VERSION,
    MprojVerificationUnit,
    MprojVerificationUnitEvidence,
)
from .mproj_exit_automaton import MprojPairedExitAutomaton

MPROJ_FRAGMENT_IR_SCHEMA_VERSION = 1
MPROJ_A64_SEMANTICS_BACKEND_VERSION = "capstone-structural-v1"
_EMPTY_SLOT = 0xFFFF_FFFF
_UNIT_MUTATION_CLASSES = {
    "cutpoint",
    "source_pc_set",
    "live_in",
    "dominance",
    "comparator",
}


@dataclass(frozen=True, slots=True)
class _CoverageUnit:
    cache_sha256: str
    source_sha256: str
    owner_fragment_index: int
    owner_record_id: str
    cache_start: int
    cache_end: int
    source_instructions: tuple[tuple[int, str, int], ...]
    required_obligations: frozenset[str]
    opaque: bool
    dependencies: frozenset[str]
    automaton_id: str
    contextual_owner_proven: bool


class MprojEvidenceTier(str, Enum):
    E0 = "E0"
    E1 = "E1"
    E2 = "E2"
    E3 = "E3"
    E4 = "E4"


class MprojIrRecordKind(str, Enum):
    FRAGMENT = "fragment"
    FUTURE = "future"


@dataclass(frozen=True, slots=True)
class MprojFragmentIR:
    record_id: str
    record_kind: MprojIrRecordKind
    record_index: int
    key: MprojDispatchKey
    body: dict[str, Any]

    def as_record(self) -> dict[str, Any]:
        return {
            "record_id": self.record_id,
            "record_kind": self.record_kind.value,
            "record_index": self.record_index,
            **self.body,
        }


@dataclass(frozen=True, slots=True)
class MprojFragmentGraph:
    cache_sha256: str
    source_sha256: str
    runtime_sha256: str
    baseline_id: str | None
    records: tuple[MprojFragmentIR, ...]
    report: dict[str, Any]


def build_mproj_fragment_graph(
    *,
    cache: MprojCache,
    source_path: Path,
    runtime_sha256: str,
    baseline_id: str | None = None,
) -> MprojFragmentGraph:
    """Normalize every active fragment and Future or emit one exact E0 record."""

    _sha256("runtime", runtime_sha256)
    if baseline_id is not None:
        _sha256("baseline", baseline_id)
    source = source_path.resolve()
    _validate_cache_source_identity(cache, source)
    source_sha256 = sha256_file(source)
    active_indices = sorted(
        value for value in set(cache.fragment_hash_slots) if value != _EMPTY_SLOT
    )
    spans = _source_spans(cache, active_indices)
    code_targets = _code_targets(cache, active_indices)
    records: list[MprojFragmentIR] = []
    for fragment_index in active_indices:
        fragment = cache.fragments[fragment_index]
        key = MprojDispatchKey.from_guest_id(
            fragment.guest_id, fragment.bindings_index
        )
        semantics = _decode_a64_semantics(
            fragment.code,
            start=fragment.code_offset_instructions * 4,
            code_targets=code_targets,
        )
        fully_decoded = bool(semantics["fully_decoded"])
        structurally_interpreted = fully_decoded and not semantics["backend_defects"]
        tier = (
            MprojEvidenceTier.E1
            if structurally_interpreted
            else MprojEvidenceTier.E0
        )
        rejection = (
            None
            if structurally_interpreted
            else (
                semantics["backend_defects"][0]
                if semantics["backend_defects"]
                else "MPROJ_A64_SEMANTICS_DECODE_INCOMPLETE"
            )
        )
        binding_sha256 = hashlib.sha256(
            cache.binding_profiles[key.bindings_index].raw
        ).hexdigest()
        metadata_sha256 = hashlib.sha256(fragment.metadata).hexdigest()
        body = {
            "schema_version": MPROJ_FRAGMENT_IR_SCHEMA_VERSION,
            "producer": "mproj_mx64_v15",
            "key": key.as_record(),
            "source_span": spans[("fragment", fragment_index)],
            "binding_profile": {
                "index": key.bindings_index,
                "sha256": binding_sha256,
                "bit_layout": "opaque",
            },
            "cache_reference": {
                "cache_sha256": cache.sha256,
                "producer_build_id": cache.producer_build_id,
                "code_offset": fragment.code_offset_instructions * 4,
                "code_size": len(fragment.code),
                "code_sha256": hashlib.sha256(fragment.code).hexdigest(),
                "prefix_len_instructions": fragment.prefix_len_instructions,
            },
            "aarch64_semantics": semantics,
            "fault_recovery": {
                "metadata_owner_fragment": fragment.metadata_owner_index,
                "metadata_size": len(fragment.metadata),
                "metadata_sha256": metadata_sha256,
                "interpretation": "runtime_owned_structural_record",
            },
            "runtime_state": {
                "guest_stack": "x13" in semantics["register_reads"]
                or "x13" in semantics["register_writes"],
                "ras_or_frame": "x29" in semantics["register_reads"]
                or "x29" in semantics["register_writes"],
                "guest_pc_bookkeeping": "x28" in semantics["register_reads"]
                or "x28" in semantics["register_writes"],
                "flags": semantics["flags"],
            },
            "future_edges": [
                item
                for item in semantics["control_flow"]
                if item.get("target_kind") in {"future_entry", "future_stub"}
            ],
            "certainty": {
                "tier": tier.value,
                "reason_code": rejection or "MPROJ_FRAGMENT_STRUCTURALLY_INTERPRETED",
                "differentially_validated": False,
                "device_validated": False,
            },
            "frequency": {
                "static_source_instruction_mass": None,
                "static_source_instruction_mass_status": "not_joined",
                "controlled_run_count": None,
                "controlled_run_frequency_status": "not_measured",
                "graph_fan_in": None,
                "graph_fan_out": len(semantics["control_flow"]),
                "library_prevalence": 1,
            },
            "execution": {
                "path": (
                    "pinned_runtime_assisted_cache"
                    if baseline_id is not None and structurally_interpreted
                    else "not_counted"
                ),
                "runtime_sha256": runtime_sha256,
                "baseline_id": baseline_id,
                "counts_toward_95_percent": False,
            },
        }
        identity_body = {
            "record_kind": MprojIrRecordKind.FRAGMENT.value,
            "record_index": fragment_index,
            **body,
        }
        records.append(
            MprojFragmentIR(
                record_id=stable_digest(identity_body),
                record_kind=MprojIrRecordKind.FRAGMENT,
                record_index=fragment_index,
                key=key,
                body=body,
            )
        )

    for future_index, future in enumerate(cache.futures):
        key = MprojDispatchKey.from_guest_id(future.guest_id, future.bindings_index)
        body = {
            "schema_version": MPROJ_FRAGMENT_IR_SCHEMA_VERSION,
            "producer": "mproj_mx64_v15",
            "key": key.as_record(),
            "source_span": spans[("future", future_index)],
            "binding_profile": {
                "index": key.bindings_index,
                "sha256": hashlib.sha256(
                    cache.binding_profiles[key.bindings_index].raw
                ).hexdigest(),
                "bit_layout": "opaque",
            },
            "cache_reference": {
                "cache_sha256": cache.sha256,
                "producer_build_id": cache.producer_build_id,
                "runtime_stub_offset": future.code_offset_instructions * 4,
            },
            "aarch64_semantics": None,
            "fault_recovery": None,
            "runtime_state": {
                "dynamic_target_required": True,
                "preserve_complete_boundary_state": True,
            },
            "future_edges": [{"kind": "dynamic_target"}],
            "certainty": {
                "tier": MprojEvidenceTier.E1.value,
                "reason_code": "MPROJ_FUTURE_STRUCTURALLY_INTERPRETED",
                "differentially_validated": False,
                "device_validated": False,
            },
            "frequency": {
                "static_source_instruction_mass": None,
                "static_source_instruction_mass_status": "not_joined",
                "controlled_run_count": None,
                "controlled_run_frequency_status": "not_measured",
                "graph_fan_in": None,
                "graph_fan_out": 1,
                "library_prevalence": 1,
            },
            "execution": {
                "path": "dynamic_future_resolver",
                "runtime_sha256": runtime_sha256,
                "baseline_id": baseline_id,
                "counts_toward_95_percent": False,
            },
        }
        identity_body = {
            "record_kind": MprojIrRecordKind.FUTURE.value,
            "record_index": future_index,
            **body,
        }
        records.append(
            MprojFragmentIR(
                record_id=stable_digest(identity_body),
                record_kind=MprojIrRecordKind.FUTURE,
                record_index=future_index,
                key=key,
                body=body,
            )
        )

    records = _attach_graph_fan_in(records)
    tier_counts: dict[str, int] = {}
    backend_defects: dict[str, int] = {}
    for record in records:
        tier = str(record.body["certainty"]["tier"])
        tier_counts[tier] = tier_counts.get(tier, 0) + 1
        semantics = record.body.get("aarch64_semantics")
        if not semantics:
            continue
        for defect in semantics["backend_defects"]:
            backend_defects[defect] = backend_defects.get(defect, 0) + 1
    body = {
        "schema_version": MPROJ_FRAGMENT_IR_SCHEMA_VERSION,
        "backend_version": MPROJ_A64_SEMANTICS_BACKEND_VERSION,
        "cache_sha256": cache.sha256,
        "source_sha256": source_sha256,
        "runtime_sha256": runtime_sha256,
        "baseline_id": baseline_id,
        "active_fragment_records": len(active_indices),
        "future_records": len(cache.futures),
        "normalized_records": len(records),
        "all_records_accounted": len(records) == len(active_indices) + len(cache.futures),
        "tier_counts": dict(sorted(tier_counts.items())),
        "backend_defect_counts": dict(sorted(backend_defects.items())),
        "record_ids_digest": stable_digest([item.record_id for item in records]),
        "coverage": {
            "required_source_instructions": None,
            "executable_source_instructions": None,
            "executable_percent": None,
            "reason_code": "MPROJ_SOURCE_INSTRUCTION_MASS_NOT_JOINED",
            "attribution_alone_does_not_count": True,
        },
    }
    report = {**body, "graph_id": stable_digest(body)}
    return MprojFragmentGraph(
        cache_sha256=cache.sha256,
        source_sha256=source_sha256,
        runtime_sha256=runtime_sha256,
        baseline_id=baseline_id,
        records=tuple(records),
        report=report,
    )


def _decode_a64_semantics(
    code: bytes,
    *,
    start: int,
    code_targets: dict[int, dict[str, Any]],
) -> dict[str, Any]:
    import capstone

    decoder = capstone.Cs(capstone.CS_ARCH_ARM64, capstone.CS_MODE_LITTLE_ENDIAN)
    decoder.detail = True
    decoder.skipdata = False
    instructions = list(decoder.disasm(code, start))
    decoded_bytes = sum(item.size for item in instructions)
    contiguous = all(
        instruction.address == start + position * 4
        for position, instruction in enumerate(instructions)
    )
    register_reads: set[str] = set()
    register_writes: set[str] = set()
    memory_bases: set[str] = set()
    memory_indices: set[str] = set()
    memory_counts = {"read": 0, "write": 0, "unknown": 0}
    control_flow: list[dict[str, Any]] = []
    traps: set[str] = set()
    backend_defects: set[str] = set()
    update_flags = 0
    structural: list[dict[str, Any]] = []
    for instruction in instructions:
        try:
            reads, writes = instruction.regs_access()
        except (capstone.CsError, AttributeError):
            reads, writes = (), ()
            backend_defects.add("MPROJ_A64_REG_ACCESS_UNAVAILABLE")
        read_names = sorted({instruction.reg_name(value) for value in reads})
        write_names = sorted({instruction.reg_name(value) for value in writes})
        register_reads.update(read_names)
        register_writes.update(write_names)
        groups = sorted(
            value
            for value in {instruction.group_name(item) for item in instruction.groups}
            if value
        )
        memory: list[dict[str, Any]] = []
        immediates: list[int] = []
        for operand in instruction.operands:
            if operand.type == capstone.CS_OP_IMM:
                immediates.append(int(operand.imm))
            if operand.type != capstone.CS_OP_MEM:
                continue
            base = instruction.reg_name(operand.mem.base) if operand.mem.base else None
            index = instruction.reg_name(operand.mem.index) if operand.mem.index else None
            if base:
                memory_bases.add(base)
            if index:
                memory_indices.add(index)
            access = int(getattr(operand, "access", 0))
            access_names: list[str] = []
            if access & capstone.CS_AC_READ:
                access_names.append("read")
                memory_counts["read"] += 1
            if access & capstone.CS_AC_WRITE:
                access_names.append("write")
                memory_counts["write"] += 1
            if not access_names:
                access_names.append("unknown")
                memory_counts["unknown"] += 1
                backend_defects.add("MPROJ_A64_MEMORY_ACCESS_UNCLASSIFIED")
            memory.append(
                {
                    "base": base,
                    "index": index,
                    "displacement": int(operand.mem.disp),
                    "access": access_names,
                }
            )
        if bool(getattr(instruction, "update_flags", False)):
            update_flags += 1
        if any(value in groups for value in ("jump", "call", "ret", "int", "iret")):
            edge: dict[str, Any] = {
                "instruction_offset": instruction.address - start,
                "mnemonic": instruction.mnemonic.lower(),
                "groups": groups,
                "indirect": not bool(immediates),
            }
            if immediates:
                target = immediates[-1]
                edge["target_code_offset"] = target
                edge.update(
                    code_targets.get(
                        target,
                        {"target_kind": "local_or_external_a64_address"},
                    )
                )
            control_flow.append(edge)
        if any(value in groups for value in ("int", "iret")) or instruction.mnemonic.lower() in {
            "svc",
            "hvc",
            "smc",
            "brk",
            "hlt",
        }:
            traps.add(instruction.mnemonic.lower())
        structural.append(
            {
                "offset": instruction.address - start,
                "size": instruction.size,
                "id": instruction.id,
                "mnemonic": instruction.mnemonic.lower(),
                "register_reads": read_names,
                "register_writes": write_names,
                "memory": memory,
                "groups": groups,
                "immediates": immediates,
                "updates_flags": bool(getattr(instruction, "update_flags", False)),
            }
        )
    fully_decoded = bool(instructions) and contiguous and decoded_bytes == len(code)
    if not fully_decoded:
        backend_defects.add("MPROJ_A64_DECODE_INCOMPLETE")
    return {
        "backend": "capstone",
        "backend_version": MPROJ_A64_SEMANTICS_BACKEND_VERSION,
        "fully_decoded": fully_decoded,
        "code_bytes": len(code),
        "decoded_bytes": decoded_bytes,
        "instruction_count": len(instructions),
        "instruction_semantics_digest": stable_digest(structural),
        "register_reads": sorted(register_reads),
        "register_writes": sorted(register_writes),
        "flags": {
            "update_instruction_count": update_flags,
            "reads_nzcv": "nzcv" in register_reads,
            "writes_nzcv": "nzcv" in register_writes or bool(update_flags),
        },
        "memory": {
            **memory_counts,
            "base_registers": sorted(memory_bases),
            "index_registers": sorted(memory_indices),
        },
        "control_flow": control_flow,
        "traps": sorted(traps),
        "backend_defects": sorted(backend_defects),
    }


def _source_spans(
    cache: MprojCache, active_indices: list[int]
) -> dict[tuple[str, int], dict[str, Any]]:
    markers: list[tuple[int, int, str, int]] = [
        (
            cache.fragments[index].guest_address,
            cache.fragments[index].bindings_index,
            "fragment",
            index,
        )
        for index in active_indices
    ] + [
        (item.guest_address, item.bindings_index, "future", index)
        for index, item in enumerate(cache.futures)
    ]
    by_binding: dict[int, list[int]] = {}
    for address, binding, _, _ in markers:
        by_binding.setdefault(binding, []).append(address)
    next_address: dict[tuple[int, int], int | None] = {}
    for binding, addresses in by_binding.items():
        unique = sorted(set(addresses))
        for position, address in enumerate(unique):
            next_address[(binding, address)] = (
                unique[position + 1] if position + 1 < len(unique) else None
            )
    result: dict[tuple[str, int], dict[str, Any]] = {}
    for address, binding, kind, index in markers:
        end = next_address[(binding, address)]
        result[(kind, index)] = {
            "start_guest_pc": f"0x{address:x}",
            "end_guest_pc_exclusive": f"0x{end:x}" if end is not None else None,
            "basis": "next_marker_in_same_binding_profile",
            "instruction_count": None,
        }
    return result


def _code_targets(
    cache: MprojCache, active_indices: list[int]
) -> dict[int, dict[str, Any]]:
    result: dict[int, dict[str, Any]] = {}
    for index in active_indices:
        offset = cache.fragments[index].code_offset_instructions * 4
        entry = result.setdefault(
            offset,
            {"target_kind": "fragment_entry", "target_fragment_indices": []},
        )
        entry["target_fragment_indices"].append(index)
    for index, future in enumerate(cache.futures):
        result[future.code_offset_instructions * 4] = {
            "target_kind": "future_entry",
            "target_future_index": index,
        }
    return result


def _attach_graph_fan_in(records: list[MprojFragmentIR]) -> list[MprojFragmentIR]:
    incoming: dict[tuple[str, int], set[tuple[str, int]]] = {}
    for record in records:
        semantics = record.body.get("aarch64_semantics") or {}
        source = (record.record_kind.value, record.record_index)
        for edge in semantics.get("control_flow", []):
            for fragment_index in edge.get("target_fragment_indices", []):
                incoming.setdefault(
                    (MprojIrRecordKind.FRAGMENT.value, int(fragment_index)), set()
                ).add(source)
            if "target_future_index" in edge:
                incoming.setdefault(
                    (
                        MprojIrRecordKind.FUTURE.value,
                        int(edge["target_future_index"]),
                    ),
                    set(),
                ).add(source)
    result: list[MprojFragmentIR] = []
    for record in records:
        body = {
            **record.body,
            "frequency": {
                **record.body["frequency"],
                "graph_fan_in": len(
                    incoming.get((record.record_kind.value, record.record_index), set())
                ),
            },
        }
        identity_body = {
            "record_kind": record.record_kind.value,
            "record_index": record.record_index,
            **body,
        }
        result.append(
            MprojFragmentIR(
                record_id=stable_digest(identity_body),
                record_kind=record.record_kind,
                record_index=record.record_index,
                key=record.key,
                body=body,
            )
        )
    return result


def _sha256(name: str, value: str) -> None:
    if len(value) != 64:
        raise MprojCacheError(f"MPROJ_FRAGMENT_IR_IDENTITY: invalid {name} SHA-256")
    try:
        int(value, 16)
    except ValueError as error:
        raise MprojCacheError(
            f"MPROJ_FRAGMENT_IR_IDENTITY: invalid {name} SHA-256"
        ) from error


def _index_verification_units_for_coverage(
    units: Iterable[MprojVerificationUnit | dict[str, Any]],
) -> tuple[dict[str, Any], dict[str, _CoverageUnit]]:
    """Validate units once and retain only coverage-relevant state."""

    indexed: dict[str, _CoverageUnit] = {}
    manifest_order: list[tuple[int, int, int, str]] = []
    successors: list[tuple[str, str]] = []
    occurrences = 0
    unique_source: set[tuple[int, str, int]] = set()
    for raw in units:
        unit = (
            raw
            if isinstance(raw, MprojVerificationUnit)
            else MprojVerificationUnit.from_record(raw)
        )
        if unit.unit_id in indexed:
            raise MprojCacheError("MPROJ_UNIT_SET: duplicate unit identity")
        source_keys = tuple(item.identity for item in unit.source_instructions)
        indexed[unit.unit_id] = _CoverageUnit(
            cache_sha256=unit.cache_sha256,
            source_sha256=unit.source_sha256,
            owner_fragment_index=unit.owner_fragment_index,
            owner_record_id=unit.owner_record_id,
            cache_start=unit.cache_start,
            cache_end=unit.cache_end,
            source_instructions=source_keys,
            required_obligations=frozenset(unit.required_obligation_ids),
            opaque=bool(unit.opaque_dependencies),
            dependencies=frozenset(unit.entry_dependency_unit_ids),
            automaton_id=MprojPairedExitAutomaton(unit).automaton_id,
            contextual_owner_proven=_has_contextual_owner_proof(unit),
        )
        for paired in unit.paired_exits:
            successors.extend(
                (successor, unit.unit_id)
                for successor in paired.successor_unit_ids
            )
        manifest_order.append(
            (
                unit.owner_fragment_index,
                unit.cache_start,
                unit.cache_end,
                unit.unit_id,
            )
        )
        occurrences += len(source_keys)
        unique_source.update(source_keys)
    manifest_order.sort()
    for left, right in zip(manifest_order, manifest_order[1:]):
        if left[0] == right[0] and left[2] > right[1]:
            raise MprojCacheError("MPROJ_UNIT_SET: cache unit ranges overlap")
    for successor, predecessor in successors:
        current = indexed.get(successor)
        if current is None:
            raise MprojCacheError("MPROJ_UNIT_SET: dependency names an unknown unit")
        indexed[successor] = _CoverageUnit(
            cache_sha256=current.cache_sha256,
            source_sha256=current.source_sha256,
            owner_fragment_index=current.owner_fragment_index,
            owner_record_id=current.owner_record_id,
            cache_start=current.cache_start,
            cache_end=current.cache_end,
            source_instructions=current.source_instructions,
            required_obligations=current.required_obligations,
            opaque=current.opaque,
            dependencies=current.dependencies | {predecessor},
            automaton_id=current.automaton_id,
            contextual_owner_proven=current.contextual_owner_proven,
        )
    if any(not item.dependencies <= indexed.keys() for item in indexed.values()):
        raise MprojCacheError("MPROJ_UNIT_SET: dependency names an unknown unit")
    body = {
        "schema_version": MPROJ_VERIFICATION_IR_SCHEMA_VERSION,
        "ir_version": MPROJ_VERIFICATION_IR_VERSION,
        "units": len(indexed),
        "unit_ids_digest": stable_digest([item[3] for item in manifest_order]),
        "source_instruction_occurrences": occurrences,
        "unique_source_instructions": len(unique_source),
        "policy": {
            "address_proximity_pairing_allowed": False,
            "opaque_dependencies_promotable": False,
            "entry_dependency_closure_required": True,
            "overlap_counted_as_exact_union": True,
        },
    }
    return {**body, "manifest_id": stable_digest(body)}, indexed


def _has_contextual_owner_proof(unit: MprojVerificationUnit) -> bool:
    """Validate the embedded proof used when the coarse join names a Future.

    The coverage ownership join predates contextual graph-span ownership and
    can classify an instruction only as a Future even though the V8+ builder
    proved one current fragment owns the complete interval.  Keep the coarse
    check for ordinary units, but recognize the hash-bound proof already in
    the unit instead of rejecting every such interval at publication time.
    """

    method = unit.pairing_proof.get("method")
    if method == "paired_cfg_identity_effect_and_endpoint_contracts_v2":
        identity_fields = (
            unit.pairing_proof.get("source_ownership_proof_id"),
            unit.pairing_proof.get("paired_cfg_proof_id"),
            *unit.pairing_proof.get("endpoint_contract_ids", ()),
        )
        if len(identity_fields) < 3:
            return False
        try:
            return all(
                isinstance(value, str)
                and len(value) == 64
                and int(value, 16) >= 0
                for value in identity_fields
            )
        except ValueError:
            return False
    if method not in {
        "exact_metadata_endpoints_contextual_unique_source_ownership",
        "exact_metadata_endpoints_contextual_unique_source_ownership_cfg",
    }:
        return False
    proof = unit.pairing_proof.get("source_ownership_proof")
    if not isinstance(proof, dict) or proof.get("unique") is not True:
        return False
    proof_id = proof.get("proof_id")
    proof_body = {key: value for key, value in proof.items() if key != "proof_id"}
    if proof_id != stable_digest(proof_body):
        return False
    owner = unit.owner_fragment_index
    if int(proof.get("owner_fragment_index", -1)) != owner:
        return False
    common = [int(value) for value in proof.get("common_candidate_fragment_indices", ())]
    method = proof.get("method")
    records = proof.get("contextually_compatible_records")
    if method == "per_instruction_unique_owner_v1":
        return common == [owner] and records == []
    if method != "interval_candidate_intersection_plus_graph_context_v1":
        return False
    if owner not in common or not isinstance(records, list) or len(records) != 1:
        return False
    record = records[0]
    if (
        int(record.get("fragment_index", -1)) != owner
        or record.get("record_id") != unit.owner_record_id
    ):
        return False
    try:
        span = record["source_span"]
        span_start = int(str(span["start_guest_pc"]), 0)
        span_end = int(str(span["end_guest_pc_exclusive"]), 0)
    except (KeyError, TypeError, ValueError):
        return False
    return all(
        span_start <= item.guest_pc and item.guest_pc + item.size <= span_end
        for item in unit.source_instructions
    )


def _validate_compact_unit_evidence(
    *,
    units: dict[str, _CoverageUnit],
    evidence: Iterable[MprojVerificationUnitEvidence | dict[str, Any]],
) -> tuple[set[str], str | None]:
    """Validate evidence with O(units) compact state instead of full IR."""

    evidence_by_unit: dict[str, MprojVerificationUnitEvidence] = {}
    identity: tuple[str, str, str] | None = None
    for raw in evidence:
        item = (
            raw
            if isinstance(raw, MprojVerificationUnitEvidence)
            else MprojVerificationUnitEvidence.from_record(raw)
        )
        item.validate_identity()
        unit = units.get(item.unit_id)
        if unit is None or item.unit_id in evidence_by_unit:
            raise MprojCacheError("MPROJ_UNIT_EVIDENCE: invalid unit evidence")
        if item.exit_automaton_id != unit.automaton_id:
            raise MprojCacheError(
                "MPROJ_UNIT_EVIDENCE: exit automaton identity is stale"
            )
        current_identity = (
            item.campaign_id,
            item.backend_id,
            item.differential_contract_id,
        )
        if identity is not None and current_identity != identity:
            raise MprojCacheError("MPROJ_UNIT_EVIDENCE: mixed evidence identities")
        identity = current_identity
        evidence_by_unit[item.unit_id] = item

    pending_dependencies = {
        unit_id: len(unit.dependencies & evidence_by_unit.keys())
        for unit_id, unit in units.items()
        if unit_id in evidence_by_unit
    }
    dependents: dict[str, list[str]] = {}
    for unit_id in evidence_by_unit:
        for dependency in units[unit_id].dependencies & evidence_by_unit.keys():
            dependents.setdefault(dependency, []).append(unit_id)
    ready = [unit_id for unit_id, count in pending_dependencies.items() if count == 0]
    heapq.heapify(ready)
    promoted: set[str] = set()
    visited = 0
    while ready:
        unit_id = heapq.heappop(ready)
        visited += 1
        unit = units[unit_id]
        item = evidence_by_unit[unit_id]
        missing = unit.dependencies - promoted
        valid = (
            item.claimed_promoted
            and not unit.opaque
            and bool(item.passing_witness_ids)
            and set(item.satisfied_obligation_ids) == unit.required_obligations
            and _UNIT_MUTATION_CLASSES <= set(item.negative_mutation_ids)
            and not missing
        )
        if item.claimed_promoted and not valid:
            raise MprojCacheError(
                "MPROJ_UNIT_PROMOTION: claimed E3 unit has incomplete proof"
            )
        if valid:
            promoted.add(unit_id)
        for dependent in dependents.get(unit_id, ()):
            pending_dependencies[dependent] -= 1
            if pending_dependencies[dependent] == 0:
                heapq.heappush(ready, dependent)
    if visited != len(evidence_by_unit):
        raise MprojCacheError("MPROJ_UNIT_DEPENDENCY: unit dependency cycle")
    return promoted, (identity[1] if identity is not None else None)


def measure_mproj_source_coverage(
    *,
    cache: MprojCache,
    source_path: Path,
    graph_report: dict[str, Any],
    graph_records: Iterable[dict[str, Any]],
    packets: Iterable[dict[str, Any]],
    packet_corpus_sha256: str | None = None,
    static_closure_report: dict[str, Any] | None = None,
    static_closure_records: Iterable[dict[str, Any]] = (),
    e3_campaign_report: dict[str, Any] | None = None,
    e3_promotion_records: Iterable[dict[str, Any]] = (),
    verification_units: Iterable[MprojVerificationUnit | dict[str, Any]] = (),
    verification_unit_evidence: Iterable[
        MprojVerificationUnitEvidence | dict[str, Any]
    ] = (),
    ownership_cache_path: Path | None = None,
) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    """Join normalized records to unique planned source-instruction mass."""

    source = source_path.resolve()
    _validate_cache_source_identity(cache, source)
    source_sha256 = sha256_file(source)
    if graph_report.get("cache_sha256") != cache.sha256:
        raise MprojCacheError("MPROJ_FRAGMENT_IR_COVERAGE: graph cache is stale")
    if graph_report.get("source_sha256") != source_sha256:
        raise MprojCacheError("MPROJ_FRAGMENT_IR_COVERAGE: graph source is stale")
    graph_identity = {
        key: value for key, value in graph_report.items() if key != "graph_id"
    }
    if graph_report.get("graph_id") != stable_digest(graph_identity):
        raise MprojCacheError("MPROJ_FRAGMENT_IR_COVERAGE: graph identity is invalid")
    if packet_corpus_sha256 is not None:
        _sha256("packet corpus", packet_corpus_sha256)
    elif ownership_cache_path is not None:
        raise MprojCacheError(
            "MPROJ_COVERAGE_OWNERSHIP_CACHE: packet corpus digest is required"
        )
    graph_by_fragment: dict[int, dict[str, Any]] = {}
    graph_by_future: dict[int, dict[str, Any]] = {}
    graph_order: list[tuple[str, int, str]] = []
    for record in graph_records:
        kind = str(record.get("record_kind"))
        index = int(record.get("record_index", -1))
        record_id = str(record.get("record_id", ""))
        _sha256("record", record_id)
        if kind == MprojIrRecordKind.FRAGMENT.value:
            target = graph_by_fragment
        elif kind == MprojIrRecordKind.FUTURE.value:
            target = graph_by_future
        else:
            raise MprojCacheError("MPROJ_FRAGMENT_IR_COVERAGE: unknown record kind")
        if index in target:
            raise MprojCacheError("MPROJ_FRAGMENT_IR_COVERAGE: duplicate record")
        target[index] = {
            "tier": (record.get("certainty") or {}).get("tier"),
            "path": (record.get("execution") or {}).get("path"),
            "record_id": record_id,
        }
        graph_order.append((kind, index, record_id))
    active_indices = sorted(
        value for value in set(cache.fragment_hash_slots) if value != _EMPTY_SLOT
    )
    if sorted(graph_by_fragment) != active_indices or sorted(graph_by_future) != list(
        range(len(cache.futures))
    ):
        raise MprojCacheError("MPROJ_FRAGMENT_IR_COVERAGE: graph accounting differs")
    if graph_report.get("record_ids_digest") != stable_digest(
        [record_id for _, _, record_id in graph_order]
    ):
        raise MprojCacheError("MPROJ_FRAGMENT_IR_COVERAGE: graph records are stale")
    static_records = tuple(static_closure_records)
    static_tiers = _validated_static_closure_tiers(
        cache=cache,
        source_sha256=source_sha256,
        graph_id=str(graph_report["graph_id"]),
        graph_order=graph_order,
        report=static_closure_report,
        records=static_records,
    )
    e3_tiers = _validated_e3_campaign_tiers(
        cache=cache,
        source_sha256=source_sha256,
        graph_order=graph_order,
        static_closure_report=static_closure_report,
        static_closure_records=static_records,
        report=e3_campaign_report,
        records=e3_promotion_records,
    )
    unit_manifest, unit_index = _index_verification_units_for_coverage(
        verification_units
    )
    promoted_unit_ids, unit_evidence_backend_id = _validate_compact_unit_evidence(
        units=unit_index,
        evidence=verification_unit_evidence,
    )
    if (
        unit_evidence_backend_id is not None
        and e3_campaign_report is not None
        and e3_campaign_report.get("backend_id")
        != unit_evidence_backend_id
    ):
        raise MprojCacheError(
            "MPROJ_FRAGMENT_IR_COVERAGE: fragment and unit backends differ"
        )
    valid_owner_ids = {
        value[2] for value in graph_order if value[0] == MprojIrRecordKind.FRAGMENT.value
    }
    for unit in unit_index.values():
        owner_fragment = cache.fragments[unit.owner_fragment_index]
        owner_cache_start = owner_fragment.code_offset_instructions * 4
        if (
            unit.cache_sha256 != cache.sha256
            or unit.source_sha256 != source_sha256
            or unit.owner_record_id not in valid_owner_ids
            or graph_by_fragment.get(unit.owner_fragment_index, {}).get("record_id")
            != unit.owner_record_id
            or not owner_cache_start <= unit.cache_start < unit.cache_end
            <= owner_cache_start + len(owner_fragment.code)
        ):
            raise MprojCacheError(
                "MPROJ_FRAGMENT_IR_COVERAGE: verification unit is stale"
            )
    promoted_unit_instruction_keys = {
        instruction
        for unit_id in promoted_unit_ids
        for instruction in unit_index[unit_id].source_instructions
    }

    try:
        from elftools.elf.elffile import ELFFile
    except ImportError as error:  # pragma: no cover - package dependency
        raise MprojCacheError("pyelftools is required for source coverage") from error
    with source.open("rb") as handle:
        elf = ELFFile(handle)
        sections = {
            index: (int(section["sh_addr"]), int(section["sh_size"]))
            for index, section in enumerate(elf.iter_sections())
        }

    ownership_identity = {
        "schema_version": 1,
        "cache_sha256": cache.sha256,
        "source_sha256": source_sha256,
        "graph_id": graph_report["graph_id"],
        "packet_corpus_sha256": packet_corpus_sha256,
    }
    ownership_join = _coverage_ownership_join(
        cache=cache,
        packets=packets,
        sections=sections,
        active_indices=active_indices,
        identity=ownership_identity,
        cache_path=ownership_cache_path,
    )
    fragment_mass: dict[int, set[tuple[int, str, int]]] = {}
    future_mass: dict[int, set[tuple[int, str, int]]] = {}
    instruction_status: dict[tuple[int, str, int], int] = {}
    instruction_tier: dict[tuple[int, str, int], int] = {}
    for item in ownership_join:
        instruction_key = (
            int(item["guest_pc"]), str(item["isa_state"]), int(item["size"])
        )
        status = int(item["status"])
        tier = 0
        for fragment_index in item["fragment_indices"]:
            fragment_index = int(fragment_index)
            fragment_mass.setdefault(fragment_index, set()).add(instruction_key)
            record = graph_by_fragment[fragment_index]
            if (
                record["tier"] != "E0"
                and record["path"] == "pinned_runtime_assisted_cache"
            ):
                status |= 1
                candidate_tier = 1
            else:
                status |= 2
                candidate_tier = 0
            tier = max(
                tier,
                candidate_tier,
                static_tiers.get(str(record["record_id"]), 0),
                e3_tiers.get(str(record["record_id"]), 0),
            )
        for future_index in item["future_indices"]:
            future_index = int(future_index)
            future_mass.setdefault(future_index, set()).add(instruction_key)
            record = graph_by_future[future_index]
            tier = max(
                tier,
                static_tiers.get(str(record["record_id"]), 0),
                e3_tiers.get(str(record["record_id"]), 0),
            )
        if instruction_key in promoted_unit_instruction_keys:
            tier = max(tier, 3)
        instruction_status[instruction_key] = status
        instruction_tier[instruction_key] = tier

    if not promoted_unit_instruction_keys <= set(instruction_status):
        raise MprojCacheError(
            "MPROJ_FRAGMENT_IR_COVERAGE: unit source PC is outside denominator"
        )
    for unit_id in promoted_unit_ids:
        unit = unit_index[unit_id]
        attributed = fragment_mass.get(unit.owner_fragment_index, set())
        if (
            not set(unit.source_instructions) <= attributed
            and not unit.contextual_owner_proven
        ):
            raise MprojCacheError(
                "MPROJ_FRAGMENT_IR_COVERAGE: unit source ownership is ambiguous"
            )

    gap_counts = {
        "MPROJ_E0_FRAGMENT_PATH": 0,
        "MPROJ_FUTURE_PATH_NOT_EXECUTABLE": 0,
        "MPROJ_NO_CACHE_ENTRY": 0,
    }
    executable = 0
    baseline_e1 = sum(bool(status & 1) for status in instruction_status.values())
    e2_or_stronger = 0
    e3_or_stronger = 0
    exact_status_counts = {"E1": 0, "E2": 0, "E3": 0, "E4": 0, "lower_tier": 0}
    for instruction_key, status in instruction_status.items():
        tier = instruction_tier.get(instruction_key, 0)
        if tier >= 1:
            executable += 1
            exact_status_counts[f"E{min(tier, 4)}"] += 1
            if tier >= 2:
                e2_or_stronger += 1
            if tier >= 3:
                e3_or_stronger += 1
        elif status & 2:
            gap_counts["MPROJ_E0_FRAGMENT_PATH"] += 1
            exact_status_counts["lower_tier"] += 1
        elif status & 4:
            gap_counts["MPROJ_FUTURE_PATH_NOT_EXECUTABLE"] += 1
            exact_status_counts["lower_tier"] += 1
        else:
            gap_counts["MPROJ_NO_CACHE_ENTRY"] += 1
            exact_status_counts["lower_tier"] += 1
    denominator = len(instruction_status)
    frequency_records: list[dict[str, Any]] = []
    for kind, index, record_id in graph_order:
        mass = (
            len(fragment_mass.get(index, set()))
            if kind == MprojIrRecordKind.FRAGMENT.value
            else len(future_mass.get(index, set()))
        )
        body = {
            "schema_version": MPROJ_FRAGMENT_IR_SCHEMA_VERSION,
            "graph_id": graph_report["graph_id"],
            "record_id": record_id,
            "record_kind": kind,
            "record_index": index,
            "static_source_instruction_mass": mass,
            "controlled_run_count": None,
            "controlled_run_frequency_status": "not_measured",
        }
        frequency_records.append({**body, "frequency_id": stable_digest(body)})
    body = {
        "schema_version": MPROJ_FRAGMENT_IR_SCHEMA_VERSION,
        "status": (
            "target_met_at_e3"
            if denominator and e3_or_stronger * 100 >= denominator * 95
            else (
                "target_met_at_e2"
                if denominator and e2_or_stronger * 100 >= denominator * 95
                else (
                    "target_met_at_e1"
                    if denominator and executable * 100 >= denominator * 95
                    else "target_not_met_at_e1"
                )
            )
        ),
        "graph_id": graph_report["graph_id"],
        "cache_sha256": cache.sha256,
        "source_sha256": source_sha256,
        "packet_corpus_sha256": packet_corpus_sha256,
        "verification_unit_manifest_id": unit_manifest["manifest_id"],
        "verification_units": {
            "defined": len(unit_index),
            "promoted": len(promoted_unit_ids),
            "exact_promoted_source_instructions": len(
                promoted_unit_instruction_keys
            ),
        },
        "denominator": {
            "kind": "unique_planned_source_instruction_boundaries",
            "instructions": denominator,
        },
        "executable": {
            "path": "hash_bound_e1_fragment_or_stronger_tier_fallback",
            "instructions": executable,
            "percent": round(executable * 100 / denominator, 6) if denominator else 0.0,
        },
        "baseline_e1": {
            "path": "pinned_runtime_assisted_fragment_only",
            "instructions": baseline_e1,
            "percent": (
                round(baseline_e1 * 100 / denominator, 6) if denominator else 0.0
            ),
        },
        "certainty_cumulative": {
            "E1_or_stronger_instructions": executable,
            "E1_or_stronger_percent": (
                round(executable * 100 / denominator, 6) if denominator else 0.0
            ),
            "E2_or_stronger_instructions": e2_or_stronger,
            "E2_or_stronger_percent": (
                round(e2_or_stronger * 100 / denominator, 6)
                if denominator
                else 0.0
            ),
            "E3_or_stronger_instructions": e3_or_stronger,
            "E3_or_stronger_percent": (
                round(e3_or_stronger * 100 / denominator, 6)
                if denominator
                else 0.0
            ),
            "E4_instructions": 0,
        },
        "exact_instruction_status": exact_status_counts,
        "gap_counts": {key: value for key, value in gap_counts.items() if value},
        "target": {
            "percent": 95.0,
            "met_at_e1": bool(denominator and executable * 100 >= denominator * 95),
            "met_at_e2": bool(
                denominator and e2_or_stronger * 100 >= denominator * 95
            ),
            "met_at_e3": bool(
                denominator and e3_or_stronger * 100 >= denominator * 95
            ),
            "instructions_to_95_percent_e1": max(
                0, (95 * denominator + 99) // 100 - executable
            ),
            "instructions_to_95_percent_e2": max(
                0, (95 * denominator + 99) // 100 - e2_or_stronger
            ),
            "instructions_to_95_percent_e3": max(
                0, (95 * denominator + 99) // 100 - e3_or_stronger
            ),
        },
        "frequency_records": len(frequency_records),
        "frequency_records_digest": stable_digest(
            [item["frequency_id"] for item in frequency_records]
        ),
        "accounting_complete": denominator
        == executable + sum(gap_counts.values()),
        "policy": {
            "source_pc_attribution_alone_counted": False,
            "future_records_counted_without_resolved_target": False,
            "e0_records_counted": False,
            "popularity_changes_correctness": False,
            "e3_requires_complete_campaign_promotion": True,
            "e3_unit_requires_complete_identity_bound_evidence": True,
            "whole_fragment_and_unit_overlap_counted_once": True,
        },
    }
    return {**body, "coverage_id": stable_digest(body)}, frequency_records


def _coverage_ownership_join(
    *,
    cache: MprojCache,
    packets: Iterable[dict[str, Any]],
    sections: dict[int, tuple[int, int]],
    active_indices: list[int],
    identity: dict[str, Any],
    cache_path: Path | None,
) -> Iterable[dict[str, Any]]:
    """Build or reuse the immutable source-PC/cache ownership join."""

    manifest_path = (
        cache_path.with_suffix(cache_path.suffix + ".manifest.json")
        if cache_path is not None
        else None
    )
    if (
        cache_path is not None
        and cache_path.is_file()
        and manifest_path is not None
        and manifest_path.is_file()
    ):
        manifest = read_json(manifest_path)
        body = {key: value for key, value in manifest.items() if key != "manifest_id"}
        if (
            manifest.get("manifest_id") != stable_digest(body)
            or manifest.get("identity") != identity
            or int(manifest.get("bytes", -1)) != cache_path.stat().st_size
            or manifest.get("sha256") != sha256_file(cache_path)
        ):
            raise MprojCacheError(
                "MPROJ_COVERAGE_OWNERSHIP_CACHE: identity or content differs"
            )
        return _validated_ownership_cache_records(cache_path, manifest)

    fragment_markers = sorted(
        (cache.fragments[index].guest_address, index) for index in active_indices
    )
    fragment_addresses = [item[0] for item in fragment_markers]
    future_markers = sorted(
        (item.guest_address, index) for index, item in enumerate(cache.futures)
    )
    future_addresses = [item[0] for item in future_markers]
    joined: dict[tuple[int, str, int], dict[str, Any]] = {}
    for packet in packets:
        boundary = (packet.get("extraction_evidence") or {}).get("boundary") or {}
        try:
            section_index = int(boundary["section_index"])
            section_offset = int(boundary["section_offset"])
            size = int(boundary.get("size", packet["code_size"]))
            section_address, section_size = sections[section_index]
        except (KeyError, TypeError, ValueError) as error:
            raise MprojCacheError(
                "MPROJ_FRAGMENT_IR_COVERAGE: packet has no exact source range"
            ) from error
        if section_offset < 0 or size <= 0 or section_offset + size > section_size:
            raise MprojCacheError(
                "MPROJ_FRAGMENT_IR_COVERAGE: packet source range is invalid"
            )
        start = section_address + section_offset
        end = start + size
        fragment_matches = [
            (index, cache.fragments[index])
            for _, index in fragment_markers[
                bisect_left(fragment_addresses, start):bisect_left(
                    fragment_addresses, end
                )
            ]
        ]
        future_matches = [
            (index, cache.futures[index])
            for _, index in future_markers[
                bisect_left(future_addresses, start):bisect_left(
                    future_addresses, end
                )
            ]
        ]
        mappings = _source_instruction_mappings(
            cache=cache,
            packet=packet,
            function_start=start,
            fragments=fragment_matches,
            futures=future_matches,
        )
        future_by_binding: dict[int, list[tuple[int, int]]] = {}
        for index, future in future_matches:
            future_by_binding.setdefault(future.bindings_index, []).append(
                (future.guest_address, index)
            )
        source_isa = (
            MprojIsaState.THUMB.value
            if str(packet.get("source_isa", "")).startswith("thumb")
            else MprojIsaState.ARM.value
        )
        for mapping in mappings:
            address = start + int(mapping["source_offset"])
            key = (address, source_isa, int(mapping.get("source_size", 0)))
            item = joined.setdefault(
                key,
                {"status": 0, "fragment_indices": set(), "future_indices": set()},
            )
            candidates = mapping.get("cache_candidates") or []
            item["fragment_indices"].update(
                int(candidate["fragment_index"]) for candidate in candidates
            )
            future_bindings = [
                int(value) for value in mapping.get("future_bindings_skipped", [])
            ]
            for binding in future_bindings:
                eligible = [
                    marker
                    for marker in future_by_binding.get(binding, ())
                    if marker[0] < address + max(key[2], 1)
                ]
                if eligible:
                    item["future_indices"].add(max(eligible)[1])
                item["status"] |= 4
            if not candidates and not future_bindings:
                item["status"] |= 8

    records = []
    record_ids = []
    for (guest_pc, isa_state, size), item in sorted(joined.items()):
        body = {
            "guest_pc": guest_pc,
            "isa_state": isa_state,
            "size": size,
            "status": int(item["status"]),
            "fragment_indices": sorted(item["fragment_indices"]),
            "future_indices": sorted(item["future_indices"]),
        }
        record = {**body, "record_id": stable_digest(body)}
        records.append(record)
        record_ids.append(record["record_id"])
    if cache_path is None:
        return records
    write_gzip_jsonl(cache_path, records)
    manifest_body = {
        "schema_version": 1,
        "cache_version": "source-pc-ownership-join-v1",
        "identity": identity,
        "records": len(records),
        "record_ids_digest": stable_digest(record_ids),
        "bytes": cache_path.stat().st_size,
        "sha256": sha256_file(cache_path),
    }
    if manifest_path is None:  # pragma: no cover - cache_path establishes it
        raise AssertionError("ownership cache manifest path is unavailable")
    write_json(
        manifest_path,
        {**manifest_body, "manifest_id": stable_digest(manifest_body)},
    )
    return records


def _validated_ownership_cache_records(
    path: Path, manifest: dict[str, Any]
) -> Iterable[dict[str, Any]]:
    record_ids: list[str] = []
    count = 0
    for record in read_jsonl(path):
        body = {key: value for key, value in record.items() if key != "record_id"}
        if record.get("record_id") != stable_digest(body):
            raise MprojCacheError(
                "MPROJ_COVERAGE_OWNERSHIP_CACHE: record identity differs"
            )
        count += 1
        record_ids.append(str(record["record_id"]))
        yield record
    if (
        count != int(manifest.get("records", -1))
        or stable_digest(record_ids) != manifest.get("record_ids_digest")
    ):
        raise MprojCacheError(
            "MPROJ_COVERAGE_OWNERSHIP_CACHE: record accounting differs"
        )


def _validated_static_closure_tiers(
    *,
    cache: MprojCache,
    source_sha256: str,
    graph_id: str,
    graph_order: list[tuple[str, int, str]],
    report: dict[str, Any] | None,
    records: Iterable[dict[str, Any]],
) -> dict[str, int]:
    values = tuple(records)
    if report is None:
        if values:
            raise MprojCacheError(
                "MPROJ_FRAGMENT_IR_COVERAGE: closure records lack a report"
            )
        return {}
    report_body = {
        key: value for key, value in report.items() if key != "closure_id"
    }
    if report.get("closure_id") != stable_digest(report_body):
        raise MprojCacheError(
            "MPROJ_FRAGMENT_IR_COVERAGE: closure identity is invalid"
        )
    if (
        report.get("cache_sha256") != cache.sha256
        or report.get("source_sha256") != source_sha256
        or report.get("graph_id") != graph_id
    ):
        raise MprojCacheError("MPROJ_FRAGMENT_IR_COVERAGE: closure is stale")
    expected = {(kind, index): record_id for kind, index, record_id in graph_order}
    tiers: dict[str, int] = {}
    decision_ids: list[str] = []
    actual: set[tuple[str, int]] = set()
    for record in values:
        decision_body = {
            key: value for key, value in record.items() if key != "decision_id"
        }
        decision_id = str(record.get("decision_id", ""))
        if decision_id != stable_digest(decision_body):
            raise MprojCacheError(
                "MPROJ_FRAGMENT_IR_COVERAGE: closure decision identity is invalid"
            )
        kind = str(record.get("record_kind"))
        index = int(record.get("record_index", -1))
        identity = (kind, index)
        if identity in actual or expected.get(identity) != record.get("record_id"):
            raise MprojCacheError(
                "MPROJ_FRAGMENT_IR_COVERAGE: closure decision is stale or duplicate"
            )
        if (
            record.get("cache_sha256") != cache.sha256
            or record.get("source_sha256") != source_sha256
            or record.get("graph_id") != graph_id
        ):
            raise MprojCacheError(
                "MPROJ_FRAGMENT_IR_COVERAGE: closure decision identity differs"
            )
        actual.add(identity)
        decision_ids.append(decision_id)
        promoted = bool(record.get("promoted"))
        tier = str(record.get("evidence_tier"))
        if promoted != (tier == "E2"):
            raise MprojCacheError(
                "MPROJ_FRAGMENT_IR_COVERAGE: closure tier is inconsistent"
            )
        if promoted:
            tiers[str(record["record_id"])] = 2
    if actual != set(expected):
        raise MprojCacheError(
            "MPROJ_FRAGMENT_IR_COVERAGE: closure accounting differs"
        )
    if (
        report.get("records") != len(values)
        or report.get("decision_ids_digest") != stable_digest(decision_ids)
    ):
        raise MprojCacheError(
            "MPROJ_FRAGMENT_IR_COVERAGE: closure record digest differs"
        )
    return tiers


def _validated_e3_campaign_tiers(
    *,
    cache: MprojCache,
    source_sha256: str,
    graph_order: list[tuple[str, int, str]],
    static_closure_report: dict[str, Any] | None,
    static_closure_records: tuple[dict[str, Any], ...],
    report: dict[str, Any] | None,
    records: Iterable[dict[str, Any]],
) -> dict[str, int]:
    values = tuple(records)
    if report is None:
        if values:
            raise MprojCacheError(
                "MPROJ_FRAGMENT_IR_COVERAGE: E3 records lack a campaign report"
            )
        return {}
    if static_closure_report is None:
        raise MprojCacheError(
            "MPROJ_FRAGMENT_IR_COVERAGE: E3 campaign lacks static closure"
        )
    report_body = {key: value for key, value in report.items() if key != "report_id"}
    if report.get("report_id") != stable_digest(report_body):
        raise MprojCacheError(
            "MPROJ_FRAGMENT_IR_COVERAGE: E3 campaign identity is invalid"
        )
    if (
        report.get("cache_sha256") != cache.sha256
        or report.get("source_sha256") != source_sha256
        or report.get("closure_id") != static_closure_report.get("closure_id")
        or report.get("runtime_sha256")
        != static_closure_report.get("runtime_sha256")
    ):
        raise MprojCacheError("MPROJ_FRAGMENT_IR_COVERAGE: E3 campaign is stale")
    if report.get("campaign_version") in {
        "generated-path-differential-merge-v2",
        "generated-path-differential-merge-v3",
        "generated-path-differential-merge-v4",
        "generated-path-differential-merge-v5",
        "generated-path-differential-merge-v6",
        "generated-path-differential-merge-v7",
        "generated-path-differential-merge-v8",
        "generated-path-differential-merge-v9",
        "generated-path-differential-merge-v10-internal-entry-anchors",
        "generated-path-differential-merge-v11-relevant-unit-states",
        "generated-path-differential-merge-v12-unit-semantic-faults",
        "generated-path-differential-merge-v13-state-bound-return",
    }:
        identity_fields = [
                "schema_version",
                "cache_sha256",
                "source_sha256",
                "runtime_sha256",
                "backend_id",
                "closure_id",
                "master_seed",
                "instruction_limit",
                "campaign_version",
                "shard_campaign_ids_digest",
                "shard_campaigns",
        ]
        if report.get("campaign_version") in {
            "generated-path-differential-merge-v3",
            "generated-path-differential-merge-v4",
            "generated-path-differential-merge-v5",
            "generated-path-differential-merge-v6",
            "generated-path-differential-merge-v7",
            "generated-path-differential-merge-v8",
            "generated-path-differential-merge-v9",
            "generated-path-differential-merge-v10-internal-entry-anchors",
            "generated-path-differential-merge-v11-relevant-unit-states",
            "generated-path-differential-merge-v12-unit-semantic-faults",
            "generated-path-differential-merge-v13-state-bound-return",
        }:
            identity_fields.insert(5, "boundary_projection_manifest_id")
            identity_fields.insert(6, "fault_scenario_suite_id")
        campaign_identity = {
            key: report.get(key) for key in identity_fields
        }
        shard_ids = report.get("shard_campaign_ids") or []
        if (
            len(shard_ids) != report.get("shard_campaigns")
            or len(set(shard_ids)) != len(shard_ids)
            or stable_digest(sorted(shard_ids))
            != report.get("shard_campaign_ids_digest")
        ):
            raise MprojCacheError(
                "MPROJ_FRAGMENT_IR_COVERAGE: E3 shard identities differ"
            )
    else:
        identity_fields = [
                "schema_version",
                "campaign_version",
                "cache_sha256",
                "source_sha256",
                "runtime_sha256",
                "backend_id",
                "closure_id",
                "master_seed",
                "recipe_ids_digest",
                "selected_decision_ids_digest",
                "selection_manifest_id",
                "instruction_limit",
        ]
        if report.get("campaign_version") in {
            "generated-path-differential-v3",
            "generated-path-differential-v4",
            "generated-path-differential-v5",
            "generated-path-differential-v6",
            "generated-path-differential-v7",
            "generated-path-differential-v8",
            "generated-path-differential-v9",
            "generated-path-differential-v10-internal-entry-anchors",
            "generated-path-differential-v11-relevant-unit-states",
            "generated-path-differential-v12-unit-semantic-faults",
            "generated-path-differential-v13-state-bound-return",
        }:
            identity_fields.insert(6, "boundary_projection_manifest_id")
            identity_fields.insert(7, "fault_scenario_suite_id")
            identity_fields.insert(-1, "required_fault_scenario_ids_digest")
        if report.get("campaign_version") in {
            "generated-path-differential-v4",
            "generated-path-differential-v5",
            "generated-path-differential-v6",
            "generated-path-differential-v7",
            "generated-path-differential-v8",
            "generated-path-differential-v9",
            "generated-path-differential-v10-internal-entry-anchors",
            "generated-path-differential-v11-relevant-unit-states",
            "generated-path-differential-v12-unit-semantic-faults",
            "generated-path-differential-v13-state-bound-return",
        }:
            identity_fields.insert(-1, "fault_scenario_planning_failures")
        campaign_identity = {
            key: report.get(key) for key in identity_fields
        }
    if report.get("campaign_id") != stable_digest(campaign_identity):
        raise MprojCacheError(
            "MPROJ_FRAGMENT_IR_COVERAGE: E3 campaign contract is invalid"
        )
    expected = {(kind, index): record_id for kind, index, record_id in graph_order}
    static_by_record = {
        str(item["record_id"]): item for item in static_closure_records
    }
    tiers: dict[str, int] = {}
    promotion_ids: list[str] = []
    actual: set[tuple[str, int]] = set()
    for record in values:
        promotion_body = {
            key: value for key, value in record.items() if key != "promotion_id"
        }
        promotion_id = str(record.get("promotion_id", ""))
        if promotion_id != stable_digest(promotion_body):
            raise MprojCacheError(
                "MPROJ_FRAGMENT_IR_COVERAGE: E3 promotion identity is invalid"
            )
        kind = str(record.get("record_kind"))
        index = int(record.get("record_index", -1))
        identity = (kind, index)
        record_id = str(record.get("record_id", ""))
        if (
            identity in actual
            or expected.get(identity) != record_id
            or record.get("campaign_id") != report.get("campaign_id")
            or record.get("closure_id") != report.get("closure_id")
            or record.get("cache_sha256") != cache.sha256
            or record.get("source_sha256") != source_sha256
            or record.get("runtime_sha256") != report.get("runtime_sha256")
            or record.get("backend_id") != report.get("backend_id")
            or record.get("boundary_projection_manifest_id")
            != report.get("boundary_projection_manifest_id")
        ):
            raise MprojCacheError(
                "MPROJ_FRAGMENT_IR_COVERAGE: E3 promotion is stale or duplicate"
            )
        if report.get("campaign_version") in {
            "generated-path-differential-merge-v2",
            "generated-path-differential-merge-v3",
            "generated-path-differential-merge-v4",
            "generated-path-differential-merge-v5",
            "generated-path-differential-merge-v6",
            "generated-path-differential-merge-v7",
            "generated-path-differential-merge-v8",
            "generated-path-differential-merge-v9",
            "generated-path-differential-merge-v10-internal-entry-anchors",
            "generated-path-differential-merge-v11-relevant-unit-states",
            "generated-path-differential-merge-v12-unit-semantic-faults",
            "generated-path-differential-merge-v13-state-bound-return",
        }:
            if record.get("shard_campaign_id") not in (
                report.get("shard_campaign_ids") or []
            ):
                raise MprojCacheError(
                    "MPROJ_FRAGMENT_IR_COVERAGE: E3 promotion shard is stale"
                )
        static = static_by_record.get(record_id)
        if (
            static is None
            or not static.get("promoted")
            or record.get("decision_id") != static.get("decision_id")
        ):
            raise MprojCacheError(
                "MPROJ_FRAGMENT_IR_COVERAGE: E3 promotion lacks matching E2"
            )
        promoted = bool(record.get("promoted"))
        if promoted != (record.get("evidence_tier") == "E3"):
            raise MprojCacheError(
                "MPROJ_FRAGMENT_IR_COVERAGE: E3 promotion tier is inconsistent"
            )
        if promoted:
            mutation = record.get("mutation_proof") or {}
            if (
                set(record.get("required_recipe_ids") or [])
                != set(record.get("passing_recipe_ids") or [])
                or len(record.get("required_recipe_ids") or [])
                != len(record.get("passing_recipe_ids") or [])
                or record.get("unvisited_outcome_ids")
                or record.get("unvisited_exit_ids")
                or record.get("unvisited_fault_ids")
                or record.get("unvisited_fault_scenario_ids")
                or not mutation.get("all_mutations_detected")
            ):
                raise MprojCacheError(
                    "MPROJ_FRAGMENT_IR_COVERAGE: E3 completeness proof differs"
                )
            tiers[record_id] = 3
        actual.add(identity)
        promotion_ids.append(promotion_id)
    if (
        report.get("selected_fragment_records") != len(values)
        or report.get("promotion_ids_digest") != stable_digest(promotion_ids)
        or report.get("e3_fragment_records") != sum(
            bool(item.get("promoted")) for item in values
        )
    ):
        raise MprojCacheError(
            "MPROJ_FRAGMENT_IR_COVERAGE: E3 campaign accounting differs"
        )
    return tiers

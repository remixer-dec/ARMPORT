"""Fail-closed static E2 closure for normalized Mproj cache records."""

from __future__ import annotations

import hashlib
from collections import Counter
from collections.abc import Iterable
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from .io import sha256_file, stable_digest
from .mproj_bindings import (
    MprojDecodedBindingProfile,
    binding_decoder_manifest,
    decode_all_mproj_binding_profiles,
)
from .mproj_bridge import (
    MprojCache,
    MprojCacheError,
    _validate_cache_source_identity,
)
from .mproj_dispatcher import MprojDispatchKey
from .mproj_fault_metadata import (
    MPROJ_FAULT_METADATA_BACKEND_VERSION,
    MPROJ_FAULT_METADATA_SCHEMA_VERSION,
)

MPROJ_STATIC_CLOSURE_SCHEMA_VERSION = 1
MPROJ_STATIC_CLOSURE_BACKEND_VERSION = "capstone-cfg-dataflow-exit-identity-v3-metadata-state"
_EMPTY_SLOT = 0xFFFF_FFFF


@dataclass(frozen=True, slots=True)
class MprojStaticClosureDecision:
    record_id: str
    record_kind: str
    record_index: int
    key: MprojDispatchKey
    cache_sha256: str
    source_sha256: str
    runtime_sha256: str
    graph_id: str
    promoted: bool
    reason_code: str
    blockers: tuple[str, ...]
    dependencies: dict[str, Any]
    decision_id: str

    def as_record(self) -> dict[str, Any]:
        return {
            "schema_version": MPROJ_STATIC_CLOSURE_SCHEMA_VERSION,
            "record_id": self.record_id,
            "record_kind": self.record_kind,
            "record_index": self.record_index,
            "key": self.key.as_record(),
            "cache_sha256": self.cache_sha256,
            "source_sha256": self.source_sha256,
            "runtime_sha256": self.runtime_sha256,
            "graph_id": self.graph_id,
            "evidence_tier": "E2" if self.promoted else "E1",
            "promoted": self.promoted,
            "reason_code": self.reason_code,
            "blockers": list(self.blockers),
            "dependencies": self.dependencies,
            "decision_id": self.decision_id,
        }


@dataclass(frozen=True, slots=True)
class MprojStaticClosure:
    decisions: tuple[MprojStaticClosureDecision, ...]
    report: dict[str, Any]


def analyze_mproj_static_closure(
    *,
    cache: MprojCache,
    source_path: Path,
    runtime_sha256: str,
    graph_report: dict[str, Any],
    graph_records: Iterable[dict[str, Any]],
    future_resolver_manifest: dict[str, Any] | None = None,
    fault_metadata_records: Iterable[dict[str, Any]] = (),
) -> MprojStaticClosure:
    """Emit one E2 decision for every normalized fragment and Future.

    This analyzer deliberately does not infer ARM-source opcode support.  It
    closes the cached AArch64 boundary with generic Capstone CFG, register
    access, and memory-operand detail.  Faultable records require a separately
    hash-bound metadata decision before they can become E2.
    """

    source = source_path.resolve()
    _validate_cache_source_identity(cache, source)
    source_sha256 = sha256_file(source)
    _sha256("runtime", runtime_sha256)
    future_resolver_id, resolved_future_indices = _validate_future_resolver_manifest(
        cache=cache,
        source_path=source,
        source_sha256=source_sha256,
        runtime_sha256=runtime_sha256,
        manifest=future_resolver_manifest,
    )
    records = tuple(graph_records)
    _validate_graph(
        cache=cache,
        source_sha256=source_sha256,
        runtime_sha256=runtime_sha256,
        graph_report=graph_report,
        graph_records=records,
    )
    metadata_records = _validate_fault_metadata_records(
        cache=cache,
        source_sha256=source_sha256,
        records=fault_metadata_records,
    )
    profiles = decode_all_mproj_binding_profiles(cache.binding_profiles)
    binding_manifest = binding_decoder_manifest(profiles)
    active_indices = sorted(
        value for value in set(cache.fragment_hash_slots) if value != _EMPTY_SLOT
    )
    code_targets = _cache_code_targets(cache, active_indices)
    decisions: list[MprojStaticClosureDecision] = []
    for record in records:
        kind = str(record["record_kind"])
        index = int(record["record_index"])
        key = _key_from_record(record["key"])
        blockers: list[str] = []
        if kind == "fragment":
            fragment = cache.fragments[index]
            analysis = _analyze_fragment(
                cache=cache,
                fragment_index=index,
                profile=profiles[fragment.bindings_index],
                code_targets=code_targets,
            )
            if not analysis["decode_complete"]:
                blockers.append("MPROJ_E2_AARCH64_DECODE_INCOMPLETE")
            blockers.extend(analysis["blockers"])
            metadata_sha256 = hashlib.sha256(fragment.metadata).hexdigest()
            faultable = bool(analysis["memory_effects"]["faultable_instructions"])
            fault_record = metadata_records.get(index)
            fault_status = (
                str(fault_record.get("status")) if fault_record is not None else None
            )
            decoded_fault_offsets = set(
                (fault_record or {}).get("fault_instruction_offsets", [])
            )
            required_fault_offsets = set(
                analysis["memory_effects"]["faultable_instructions"]
            )
            if faultable and (
                fault_status != "decoded"
                or not required_fault_offsets <= decoded_fault_offsets
            ):
                blockers.append("MPROJ_E2_FAULT_METADATA_UNDECODED")
            dependencies = {
                "binding_profile": {
                    "index": fragment.bindings_index,
                    "profile_id": profiles[fragment.bindings_index].profile_id,
                    "raw_sha256": profiles[fragment.bindings_index].raw_sha256,
                    "fixed_gpr_materialization": "r0-r15_to_w0-w15",
                    "vector_materialization": "decoded_s_d_q_alias_image",
                    "dematerialization": "dirty_bindings_to_canonical_image",
                },
                "decode": analysis["decode"],
                "entry_register_sources": analysis["entry_register_sources"],
                "memory_effects": analysis["memory_effects"],
                "cfg": analysis["cfg"],
                "exit_profiles": analysis["exit_profiles"],
                "runtime_prefix": {
                    "descriptor_value": fragment.prefix_len_instructions,
                    "handling": "replaced_by_exact_direct_materialization",
                },
                "fault_metadata": {
                    "sha256": metadata_sha256,
                    "bytes": len(fragment.metadata),
                    "faultable": faultable,
                    "status": fault_status or "not_decoded",
                    "metadata_record_id": (
                        fault_record.get("metadata_record_id")
                        if fault_record is not None
                        else None
                    ),
                    "required_fault_instruction_offsets": sorted(required_fault_offsets),
                    "decoded_fault_instruction_offsets": sorted(decoded_fault_offsets),
                },
            }
        elif kind == "future":
            future = cache.futures[index]
            if future_resolver_id is None or index not in resolved_future_indices:
                blockers.append("MPROJ_E2_FUTURE_RESOLVER_UNDECLARED")
            dependencies = {
                "binding_profile": {
                    "index": future.bindings_index,
                    "profile_id": profiles[future.bindings_index].profile_id,
                    "raw_sha256": profiles[future.bindings_index].raw_sha256,
                    "materialization": "complete_boundary_state",
                },
                "resolver": {
                    "existing_exact_fragment_first": True,
                    "declared_fallback_id": future_resolver_id,
                    "unchecked_native_targets_admitted": False,
                },
            }
        else:  # validation above makes this unreachable
            raise MprojCacheError("MPROJ_E2_GRAPH: unknown record kind")
        blockers = list(dict.fromkeys(blockers))
        promoted = not blockers
        reason = (
            "MPROJ_E2_STATIC_CLOSURE_COMPLETE"
            if promoted
            else blockers[0]
        )
        decision_body = {
            "schema_version": MPROJ_STATIC_CLOSURE_SCHEMA_VERSION,
            "record_id": str(record["record_id"]),
            "record_kind": kind,
            "record_index": index,
            "key": key.as_record(),
            "cache_sha256": cache.sha256,
            "source_sha256": source_sha256,
            "runtime_sha256": runtime_sha256,
            "graph_id": str(graph_report["graph_id"]),
            "evidence_tier": "E2" if promoted else "E1",
            "promoted": promoted,
            "reason_code": reason,
            "blockers": blockers,
            "dependencies": dependencies,
        }
        decisions.append(
            MprojStaticClosureDecision(
                record_id=str(record["record_id"]),
                record_kind=kind,
                record_index=index,
                key=key,
                cache_sha256=cache.sha256,
                source_sha256=source_sha256,
                runtime_sha256=runtime_sha256,
                graph_id=str(graph_report["graph_id"]),
                promoted=promoted,
                reason_code=reason,
                blockers=tuple(blockers),
                dependencies=dependencies,
                decision_id=stable_digest(decision_body),
            )
        )

    reason_counts = Counter(item.reason_code for item in decisions)
    blocker_counts = Counter(
        blocker for item in decisions for blocker in item.blockers
    )
    e2_count = sum(item.promoted for item in decisions)
    body = {
        "schema_version": MPROJ_STATIC_CLOSURE_SCHEMA_VERSION,
        "backend_version": MPROJ_STATIC_CLOSURE_BACKEND_VERSION,
        "cache_sha256": cache.sha256,
        "source_sha256": source_sha256,
        "runtime_sha256": runtime_sha256,
        "graph_id": graph_report["graph_id"],
        "binding_decoder_manifest_id": binding_manifest["manifest_id"],
        "future_resolver_id": future_resolver_id,
        "records": len(decisions),
        "e2_records": e2_count,
        "lower_tier_records": len(decisions) - e2_count,
        "all_records_accounted": len(decisions)
        == len(active_indices) + len(cache.futures),
        "reason_counts": dict(sorted(reason_counts.items())),
        "blocker_counts": dict(sorted(blocker_counts.items())),
        "decision_ids_digest": stable_digest(
            [item.decision_id for item in decisions]
        ),
        "policy": {
            "arm_source_opcode_whitelist_used": False,
            "unchecked_address_admitted": False,
            "fault_metadata_parse_is_not_promotion": True,
            "android_or_device_evidence_claimed": False,
        },
    }
    report = {**body, "closure_id": stable_digest(body)}
    return MprojStaticClosure(tuple(decisions), report)


def _analyze_fragment(
    *,
    cache: MprojCache,
    fragment_index: int,
    profile: MprojDecodedBindingProfile,
    code_targets: dict[int, dict[str, Any]],
) -> dict[str, Any]:
    try:
        import capstone
    except ImportError as error:  # pragma: no cover - project dependency
        raise MprojCacheError("MPROJ_E2_BACKEND: capstone is required") from error

    fragment = cache.fragments[fragment_index]
    start = fragment.code_offset_instructions * 4
    end = start + len(fragment.code)
    decoder = capstone.Cs(
        capstone.CS_ARCH_ARM64, capstone.CS_MODE_LITTLE_ENDIAN
    )
    decoder.detail = True
    decoder.skipdata = False
    instructions: list[Any] = []
    undecoded_slot_offsets: list[int] = []
    for offset in range(0, len(fragment.code), 4):
        instruction = next(
            decoder.disasm(fragment.code[offset:offset + 4], start + offset), None
        )
        if (
            instruction is None
            or instruction.address != start + offset
            or instruction.size != 4
        ):
            undecoded_slot_offsets.append(offset)
        else:
            instructions.append(instruction)
    boundaries = {item.address for item in instructions}
    reachable_addresses, missing_reachable_addresses = _reachable_instruction_addresses(
        instructions, start=start, end=end
    )
    reachable_instructions = [
        item for item in instructions if item.address in reachable_addresses
    ]
    decode_complete = (
        bool(reachable_instructions)
        and start in reachable_addresses
        and not missing_reachable_addresses
    )
    blockers: list[str] = []
    written: set[str] = set()
    entry_reads: set[str] = set()
    memory_classes: Counter[str] = Counter()
    faultable_instructions: set[int] = set()
    edges: list[dict[str, Any]] = []
    required_path_outcomes: list[dict[str, Any]] = []
    exit_profile_indices: set[int] = set()
    instructions_by_address = {item.address: item for item in instructions}
    for instruction in reachable_instructions:
        try:
            reads, writes = _instruction_register_access(instruction)
        except (capstone.CsError, AttributeError):
            reads, writes = set(), set()
            blockers.append("MPROJ_E2_REGISTER_ACCESS_UNAVAILABLE")
        entry_reads.update(value for value in reads if value not in written)
        written.update(writes)
        for operand in instruction.operands:
            if operand.type != capstone.CS_OP_MEM:
                continue
            if instruction.mnemonic.lower().startswith("prf"):
                memory_classes["nonfaulting_prefetch_hint"] += 1
                continue
            base = _normalize_register(
                instruction.reg_name(operand.mem.base) if operand.mem.base else ""
            )
            index = _normalize_register(
                instruction.reg_name(operand.mem.index) if operand.mem.index else ""
            )
            classification = (
                "bounded_cache_literal"
                if _has_immediate_pc_relative_cache_base(
                    instruction=instruction,
                    base=base,
                    instructions_by_address=instructions_by_address,
                    cache_image_size=cache.code_image_size,
                )
                else _classify_memory(base, index, int(operand.mem.disp))
            )
            if classification is None:
                blockers.append("MPROJ_E2_MEMORY_EFFECT_UNCLASSIFIED")
                memory_classes["unclassified"] += 1
            else:
                memory_classes[classification] += 1
                if classification == "bounded_guest_memory_or_fault":
                    faultable_instructions.add(instruction.address - start)
            if (
                int(getattr(operand, "access", 0)) == 0
                and instruction.mnemonic.lower() not in {"ld1", "ld2", "ld3", "ld4"}
            ):
                blockers.append("MPROJ_E2_MEMORY_ACCESS_UNCLASSIFIED")
        groups = {
            instruction.group_name(group)
            for group in instruction.groups
            if instruction.group_name(group)
        }
        if groups & {"jump", "call", "ret", "return", "int", "iret"}:
            edge, edge_blockers = _classify_control_edge(
                instruction=instruction,
                start=start,
                end=end,
                boundaries=boundaries,
                code_targets=code_targets,
                cache=cache,
            )
            edges.append(edge)
            blockers.extend(edge_blockers)
            exit_profile_indices.update(edge.get("target_binding_indices", []))
            required_path_outcomes.extend(
                _conditional_path_outcomes(
                    instruction=instruction,
                    fragment_start=start,
                    fragment_end=end,
                )
            )

    entry_sources: dict[str, str] = {}
    bound_vectors = {f"v{item.host_register}" for item in profile.vector_bindings}
    for register in sorted(entry_reads):
        source = _entry_register_source(register, bound_vectors)
        if source is None:
            blockers.append("MPROJ_E2_ENTRY_REGISTER_SOURCE_UNDECLARED")
            entry_sources[register] = "undeclared"
        else:
            entry_sources[register] = source
    for index in exit_profile_indices:
        if not 0 <= index < len(cache.binding_profiles):
            blockers.append("MPROJ_E2_EXIT_PROFILE_INVALID")
    final_instruction = next(
        (
            item
            for item in reachable_instructions
            if item.address + item.size == end
        ),
        None,
    )
    if final_instruction is not None and _instruction_has_fallthrough(final_instruction):
        fallthrough = code_targets.get(end)
        edge = {
            "instruction_offset": final_instruction.address - start,
            "mnemonic": final_instruction.mnemonic.lower(),
            "kind": "fragment_end_fallthrough",
            "target_code_offset": end,
        }
        if fallthrough is None:
            blockers.append("MPROJ_E2_FALLTHROUGH_TARGET_UNVALIDATED")
            edge["target_kind"] = "unvalidated_nonlocal_target"
        else:
            edge.update(fallthrough)
            exit_profile_indices.update(
                fallthrough.get("target_binding_indices", [])
            )
        edges.append(edge)
    edges = [_with_edge_id(item) for item in edges]
    required_exits = _required_fragment_exits(edges)
    return {
        "decode_complete": decode_complete,
        "blockers": list(dict.fromkeys(blockers)),
        "decode": {
            "backend": "capstone",
            "backend_version": getattr(capstone, "__version__", "unknown"),
            "code_offset": start,
            "code_size": len(fragment.code),
            "instruction_count": len(instructions),
            "code_slot_count": len(fragment.code) // 4,
            "reachable_instruction_count": len(reachable_instructions),
            "reachable_instruction_boundaries_digest": stable_digest(
                sorted(reachable_addresses)
            ),
            "instruction_boundaries_digest": stable_digest(sorted(boundaries)),
            "complete": decode_complete,
            "undecoded_slot_offsets": undecoded_slot_offsets,
            "missing_reachable_instruction_offsets": sorted(
                address - start for address in missing_reachable_addresses
            ),
            "unreachable_embedded_data_allowed": True,
        },
        "entry_register_sources": entry_sources,
        "memory_effects": {
            "classes": dict(sorted(memory_classes.items())),
            "faultable_instructions": sorted(faultable_instructions),
            "all_addresses_bounded_or_typed": "unclassified" not in memory_classes,
        },
        "cfg": {
            "edges": edges,
            "edge_count": len(edges),
            "required_path_outcomes": required_path_outcomes,
            "required_exits": required_exits,
            "all_local_targets_are_instruction_boundaries": not any(
                item == "MPROJ_E2_LOCAL_TARGET_NOT_INSTRUCTION_BOUNDARY"
                for item in blockers
            ),
        },
        "exit_profiles": {
            "binding_indices": sorted(exit_profile_indices),
            "dematerialization": "exact_target_profile_or_runtime_resolver",
        },
    }


def _conditional_path_outcomes(
    *, instruction: Any, fragment_start: int, fragment_end: int
) -> list[dict[str, Any]]:
    import capstone

    immediates = [
        int(operand.imm)
        for operand in instruction.operands
        if operand.type == capstone.CS_OP_IMM
    ]
    if not immediates:
        return []
    groups = {
        instruction.group_name(group)
        for group in instruction.groups
        if instruction.group_name(group)
    }
    if "jump" not in groups or "call" in groups:
        return []
    mnemonic = instruction.mnemonic.lower()
    unconditional = mnemonic == "b" and str(instruction.op_str).lstrip().startswith("#")
    if unconditional:
        return []
    offset = instruction.address - fragment_start
    target = immediates[-1]
    outcomes = []
    for name, address in (
        ("taken", target),
        ("fallthrough", instruction.address + instruction.size),
    ):
        body = {
            "instruction_offset": offset,
            "outcome": name,
            "target_code_offset": address,
            "target_scope": (
                "local"
                if fragment_start <= address < fragment_end
                else "boundary"
            ),
        }
        outcomes.append({**body, "outcome_id": stable_digest(body)})
    return outcomes


def _instruction_has_fallthrough(instruction: Any) -> bool:
    groups = {
        instruction.group_name(group)
        for group in instruction.groups
        if instruction.group_name(group)
    }
    if groups & {"call", "ret", "return", "int", "iret"}:
        return False
    if "jump" not in groups:
        return True
    return instruction.mnemonic.lower() != "b"


def _reachable_instruction_addresses(
    instructions: list[Any], *, start: int, end: int
) -> tuple[set[int], set[int]]:
    """Return the exact generic CFG reachability closure from fragment entry."""

    import capstone

    by_address = {item.address: item for item in instructions}
    pending = [start]
    reached: set[int] = set()
    missing: set[int] = set()
    while pending:
        address = pending.pop()
        instruction = by_address.get(address)
        if address in reached or address in missing:
            continue
        if instruction is None:
            missing.add(address)
            continue
        reached.add(address)
        groups = {
            instruction.group_name(group)
            for group in instruction.groups
            if instruction.group_name(group)
        }
        if "jump" in groups or "call" in groups:
            for operand in instruction.operands:
                if operand.type != capstone.CS_OP_IMM:
                    continue
                target = int(operand.imm)
                if start <= target < end:
                    pending.append(target)
        if _instruction_has_fallthrough(instruction):
            successor = instruction.address + instruction.size
            if successor < end:
                pending.append(successor)
    return reached, missing


def _has_immediate_pc_relative_cache_base(
    *,
    instruction: Any,
    base: str | None,
    instructions_by_address: dict[int, Any],
    cache_image_size: int,
) -> bool:
    """Recognize the adjacent ADR/ADRP + memory table-load idiom exactly."""

    import capstone

    if base is None:
        return False
    producer = instructions_by_address.get(instruction.address - 4)
    if producer is None or producer.mnemonic.lower() not in {"adr", "adrp"}:
        return False
    registers = [
        _normalize_register(producer.reg_name(operand.reg))
        for operand in producer.operands
        if operand.type == capstone.CS_OP_REG
    ]
    immediates = [
        int(operand.imm)
        for operand in producer.operands
        if operand.type == capstone.CS_OP_IMM
    ]
    return bool(
        registers
        and immediates
        and registers[0] == base
        and 0 <= immediates[-1] < cache_image_size
    )


def _with_edge_id(edge: dict[str, Any]) -> dict[str, Any]:
    return {**edge, "edge_id": stable_digest(edge)}


def _required_fragment_exits(edges: list[dict[str, Any]]) -> list[dict[str, Any]]:
    result: list[dict[str, Any]] = []
    seen: set[str] = set()
    for edge in edges:
        target_kind = str(edge.get("target_kind", ""))
        if target_kind in {"local_instruction", "invalid_local_target"}:
            continue
        body = {
            "edge_id": edge["edge_id"],
            "instruction_offset": edge["instruction_offset"],
            "target_kind": target_kind,
            "target_code_offset": edge.get("target_code_offset"),
            "resolver_path": edge.get("resolver_path"),
            "target_fragment_indices": edge.get("target_fragment_indices", []),
            "target_future_index": edge.get("target_future_index"),
            "target_binding_indices": edge.get("target_binding_indices", []),
            "target_code_sha256": edge.get("target_code_sha256"),
        }
        exit_id = stable_digest(body)
        if exit_id not in seen:
            result.append({**body, "exit_id": exit_id})
            seen.add(exit_id)
    return result


def _classify_control_edge(
    *, instruction: Any,
    start: int,
    end: int,
    boundaries: set[int],
    code_targets: dict[int, dict[str, Any]],
    cache: MprojCache,
) -> tuple[dict[str, Any], list[str]]:
    import capstone

    immediates = [
        int(operand.imm)
        for operand in instruction.operands
        if operand.type == capstone.CS_OP_IMM
    ]
    registers = [
        _normalize_register(instruction.reg_name(operand.reg))
        for operand in instruction.operands
        if operand.type == capstone.CS_OP_REG
    ]
    blockers: list[str] = []
    edge: dict[str, Any] = {
        "instruction_offset": instruction.address - start,
        "mnemonic": instruction.mnemonic.lower(),
    }
    if immediates:
        target = immediates[-1]
        edge["target_code_offset"] = target
        if start <= target < end:
            edge["target_kind"] = "local_instruction"
            if target not in boundaries:
                blockers.append("MPROJ_E2_LOCAL_TARGET_NOT_INSTRUCTION_BOUNDARY")
                edge["target_kind"] = "invalid_local_target"
        else:
            target_record = code_targets.get(target)
            if target_record is None:
                if _is_exact_cache_helper_boundary(cache, target):
                    code = cache.code_image[target:target + 4]
                    edge.update(
                        {
                            "target_kind": "declared_cache_runtime_helper",
                            "resolver_path": "stop_before_exact_hash_bound_helper",
                            "target_code_sha256": hashlib.sha256(code).hexdigest(),
                        }
                    )
                else:
                    edge["target_kind"] = "unvalidated_nonlocal_target"
                    blockers.append("MPROJ_E2_NONLOCAL_TARGET_UNVALIDATED")
            else:
                edge.update(target_record)
    elif instruction.mnemonic.lower().startswith("ret") or "x30" in registers:
        edge.update(
            {
                "target_kind": "runtime_native_return_boundary",
                "resolver_path": "native_return_sentinel",
            }
        )
    else:
        edge.update(
            {
                "target_kind": "declared_indirect_resolver",
                "target_registers": [value for value in registers if value],
                "resolver_path": "typed_guest_or_runtime_indirect_boundary",
            }
        )
    if any(
        instruction.group_name(group) in {"int", "iret"}
        for group in instruction.groups
    ):
        edge["target_kind"] = "typed_trap_or_syscall_boundary"
    return edge, blockers


def _classify_memory(
    base: str | None, index: str | None, displacement: int
) -> str | None:
    if base == "sp":
        if 0 <= displacement < 256:
            return "canonical_vector_image"
        return "bounded_native_stack"
    if base == "x29":
        return "bounded_ras"
    if base in {f"x{value}" for value in range(19, 28)}:
        return "bounded_native_context"
    if base == "x18":
        return "bounded_thread_tls_context"
    if base in {f"x{value}" for value in range(16)} | {"x28"}:
        if index is None or index in {
            *(f"x{value}" for value in range(18)),
            "constant_zero",
        }:
            return "bounded_guest_memory_or_fault"
    if base in {"x16", "x17"}:
        return "bounded_guest_memory_or_fault"
    if base is None:
        return "bounded_cache_literal"
    return None


def _instruction_register_access(instruction: Any) -> tuple[set[str], set[str]]:
    """Normalize Capstone access, preferring its per-operand detail.

    Capstone 5 reports several A64 compare operands as writes in regs_access(),
    even though their explicit operand access is read-only.  It also reports
    the destination of FP-immediate FMOV as read/write.  Reconcile explicit
    operands first while retaining true implicit registers such as NZCV/LR.
    """

    import capstone

    raw_reads, raw_writes = instruction.regs_access()
    reads = {
        value
        for value in (
            _normalize_register(instruction.reg_name(register))
            for register in raw_reads
        )
        if value is not None
    }
    writes = {
        value
        for value in (
            _normalize_register(instruction.reg_name(register))
            for register in raw_writes
        )
        if value is not None
    }
    for operand in instruction.operands:
        if operand.type != capstone.CS_OP_REG:
            continue
        register = _normalize_register(instruction.reg_name(operand.reg))
        access = int(getattr(operand, "access", 0))
        if register is None or access == 0:
            continue
        reads.discard(register)
        writes.discard(register)
        if access & capstone.CS_AC_READ:
            reads.add(register)
        if access & capstone.CS_AC_WRITE:
            writes.add(register)

    operands = list(instruction.operands)
    if (
        instruction.mnemonic.lower() == "fmov"
        and len(operands) >= 2
        and operands[0].type == capstone.CS_OP_REG
        and operands[1].type == capstone.CS_OP_FP
    ):
        destination = _normalize_register(instruction.reg_name(operands[0].reg))
        reads.discard(destination)
        if destination is not None:
            writes.add(destination)
    if (
        instruction.mnemonic.lower() in {"ld1", "ld2", "ld3", "ld4"}
        and "{" in instruction.op_str
        and "}," in instruction.op_str
        and "}[" not in instruction.op_str.replace(" ", "")
    ):
        # Whole-vector structure loads overwrite each listed vector.  Capstone
        # 5 marks these operands read/write; lane loads are intentionally not
        # normalized because they retain the other lanes.
        for operand in operands:
            if operand.type != capstone.CS_OP_REG:
                continue
            destination = _normalize_register(instruction.reg_name(operand.reg))
            reads.discard(destination)
            if destination is not None:
                writes.add(destination)
    return reads, writes


def _entry_register_source(
    register: str, bound_vectors: set[str]
) -> str | None:
    if register in {f"x{value}" for value in range(16)}:
        return "guest_gpr_state"
    if register == "x28":
        return "guest_pc_bookkeeping"
    if register == "x29":
        return "runtime_ras"
    if register == "x30":
        return "native_return_sentinel"
    if register == "sp":
        return "canonical_vector_image_and_native_stack"
    if register in {"nzcv", "fpcr", "fpsr"}:
        return "guest_cpsr_fpscr"
    if register in bound_vectors:
        return "decoded_vector_binding"
    if register.startswith("v") and register[1:].isdigit():
        return None
    if register in {"x16", "x17"}:
        return "deterministic_scratch"
    if register == "x18":
        return "thread_tls_context"
    if register in {f"x{value}" for value in range(19, 28)}:
        return "bounded_native_context"
    if register == "constant_zero":
        return "architectural_zero"
    return None


def _normalize_register(name: str) -> str | None:
    value = name.lower()
    if not value:
        return None
    aliases = {"fp": "x29", "lr": "x30", "wsp": "sp", "xzr": "constant_zero", "wzr": "constant_zero"}
    if value in aliases:
        return aliases[value]
    if value[0] in {"w", "x"} and value[1:].isdigit():
        return f"x{int(value[1:])}"
    if value[0] in {"b", "h", "s", "d", "q", "v"} and value[1:].isdigit():
        return f"v{int(value[1:])}"
    return value


def _cache_code_targets(
    cache: MprojCache, active_indices: list[int]
) -> dict[int, dict[str, Any]]:
    result: dict[int, dict[str, Any]] = {}
    for index in active_indices:
        fragment = cache.fragments[index]
        offset = fragment.code_offset_instructions * 4
        entry = result.setdefault(
            offset,
            {
                "target_kind": "validated_fragment_entry",
                "target_fragment_indices": [],
                "target_binding_indices": [],
            },
        )
        entry["target_fragment_indices"].append(index)
        entry["target_binding_indices"].append(fragment.bindings_index)
    for index, future in enumerate(cache.futures):
        result[future.code_offset_instructions * 4] = {
            "target_kind": "validated_future_entry",
            "target_future_index": index,
            "target_binding_indices": [future.bindings_index],
        }
    starts = [
        *(cache.fragments[index].code_offset_instructions * 4 for index in active_indices),
        *(item.code_offset_instructions * 4 for item in cache.futures),
    ]
    if starts:
        for offset in range(0, min(starts), 4):
            result.setdefault(
                offset,
                {
                    "target_kind": "validated_runtime_prefix_boundary",
                    "resolver_path": "stop_before_hash_bound_runtime_prefix",
                    "target_code_sha256": hashlib.sha256(
                        cache.code_image[offset:offset + 4]
                    ).hexdigest(),
                    "target_binding_indices": [],
                },
            )
    return result


def _is_exact_cache_helper_boundary(cache: MprojCache, target: int) -> bool:
    if target < 0 or target % 4 or target + 4 > cache.code_size:
        return False
    try:
        import capstone
    except ImportError:  # pragma: no cover - project dependency
        return False
    decoder = capstone.Cs(
        capstone.CS_ARCH_ARM64, capstone.CS_MODE_LITTLE_ENDIAN
    )
    instruction = next(
        decoder.disasm(cache.code_image[target:target + 4], target), None
    )
    return instruction is not None and instruction.address == target and instruction.size == 4


def _validate_graph(
    *,
    cache: MprojCache,
    source_sha256: str,
    runtime_sha256: str,
    graph_report: dict[str, Any],
    graph_records: tuple[dict[str, Any], ...],
) -> None:
    report_body = {
        key: value for key, value in graph_report.items() if key != "graph_id"
    }
    if graph_report.get("graph_id") != stable_digest(report_body):
        raise MprojCacheError("MPROJ_E2_GRAPH: graph identity is invalid")
    if (
        graph_report.get("cache_sha256") != cache.sha256
        or graph_report.get("source_sha256") != source_sha256
        or graph_report.get("runtime_sha256") != runtime_sha256
    ):
        raise MprojCacheError("MPROJ_E2_GRAPH: source/cache/runtime identity is stale")
    active = sorted(
        value for value in set(cache.fragment_hash_slots) if value != _EMPTY_SLOT
    )
    expected = {
        *(('fragment', index) for index in active),
        *(('future', index) for index in range(len(cache.futures))),
    }
    actual: set[tuple[str, int]] = set()
    ids: list[str] = []
    for record in graph_records:
        kind = str(record.get("record_kind"))
        index = int(record.get("record_index", -1))
        identity_body = {
            "record_kind": kind,
            "record_index": index,
            **{
                key: value
                for key, value in record.items()
                if key not in {"record_id", "record_kind", "record_index"}
            },
        }
        record_id = str(record.get("record_id", ""))
        if record_id != stable_digest(identity_body):
            raise MprojCacheError("MPROJ_E2_GRAPH: record identity is invalid")
        if (kind, index) in actual:
            raise MprojCacheError("MPROJ_E2_GRAPH: duplicate record")
        actual.add((kind, index))
        ids.append(record_id)
        key = _key_from_record(record["key"])
        cache_item = (
            cache.fragments[index] if kind == "fragment" else cache.futures[index]
        )
        if key != MprojDispatchKey.from_guest_id(
            cache_item.guest_id, cache_item.bindings_index
        ):
            raise MprojCacheError("MPROJ_E2_GRAPH: dispatch key is stale")
        binding_hash = hashlib.sha256(
            cache.binding_profiles[cache_item.bindings_index].raw
        ).hexdigest()
        if (record.get("binding_profile") or {}).get("sha256") != binding_hash:
            raise MprojCacheError("MPROJ_E2_GRAPH: binding identity is stale")
    if actual != expected:
        raise MprojCacheError("MPROJ_E2_GRAPH: normalized accounting differs")
    if graph_report.get("record_ids_digest") != stable_digest(ids):
        raise MprojCacheError("MPROJ_E2_GRAPH: record order is stale")


def _validate_fault_metadata_records(
    *, cache: MprojCache, source_sha256: str, records: Iterable[dict[str, Any]]
) -> dict[int, dict[str, Any]]:
    result: dict[int, dict[str, Any]] = {}
    for record in records:
        body = {key: value for key, value in record.items() if key != "metadata_record_id"}
        if record.get("metadata_record_id") != stable_digest(body):
            raise MprojCacheError("MPROJ_E2_FAULT_METADATA: record identity is invalid")
        if (
            record.get("cache_sha256") != cache.sha256
            or record.get("source_sha256") != source_sha256
        ):
            raise MprojCacheError("MPROJ_E2_FAULT_METADATA: record is stale")
        if (
            record.get("schema_version") != MPROJ_FAULT_METADATA_SCHEMA_VERSION
            or record.get("backend_version") != MPROJ_FAULT_METADATA_BACKEND_VERSION
        ):
            raise MprojCacheError("MPROJ_E2_FAULT_METADATA: decoder is unsupported")
        digest = str(record.get("metadata_sha256", ""))
        _sha256("fault metadata", digest)
        fragment_index = int(record.get("fragment_index", -1))
        if fragment_index < 0 or fragment_index >= len(cache.fragments):
            raise MprojCacheError("MPROJ_E2_FAULT_METADATA: invalid fragment index")
        fragment = cache.fragments[fragment_index]
        if digest != hashlib.sha256(fragment.metadata).hexdigest():
            raise MprojCacheError("MPROJ_E2_FAULT_METADATA: metadata hash is stale")
        if record.get("code_sha256") != hashlib.sha256(fragment.code).hexdigest():
            raise MprojCacheError("MPROJ_E2_FAULT_METADATA: code hash is stale")
        if record.get("metadata_owner_fragment") != fragment.metadata_owner_index:
            raise MprojCacheError("MPROJ_E2_FAULT_METADATA: owner is stale")
        _sha256("fault metadata stream", str(record.get("metadata_stream_id", "")))
        status = str(record.get("status", ""))
        if status not in {"decoded", "unknown"}:
            raise MprojCacheError("MPROJ_E2_FAULT_METADATA: invalid status")
        for field in (
            "fault_instruction_offsets",
            "restart_instruction_offsets",
            "return_target_instruction_offsets",
        ):
            offsets = record.get(field, [])
            if (
                not isinstance(offsets, list)
                or offsets != sorted(set(offsets))
                or any(
                    not isinstance(value, int)
                    or value < 0
                    or value % 4
                    or value >= len(fragment.code)
                    for value in offsets
                )
            ):
                raise MprojCacheError("MPROJ_E2_FAULT_METADATA: invalid event offsets")
        if fragment_index in result:
            raise MprojCacheError("MPROJ_E2_FAULT_METADATA: duplicate fragment record")
        result[fragment_index] = record
    return result


def _validate_future_resolver_manifest(
    *,
    cache: MprojCache,
    source_path: Path,
    source_sha256: str,
    runtime_sha256: str,
    manifest: dict[str, Any] | None,
) -> tuple[str | None, frozenset[int]]:
    if manifest is None:
        return None, frozenset()
    body = {key: value for key, value in manifest.items() if key != "resolver_id"}
    resolver_id = str(manifest.get("resolver_id", ""))
    if resolver_id != stable_digest(body):
        raise MprojCacheError("MPROJ_E2_FUTURE_RESOLVER: identity is invalid")
    if (
        manifest.get("schema_version") != 1
        or manifest.get("resolver_version") != "unicorn-source-future-v2"
        or manifest.get("cache_sha256") != cache.sha256
        or manifest.get("source_sha256") != source_sha256
        or manifest.get("runtime_sha256") != runtime_sha256
    ):
        raise MprojCacheError("MPROJ_E2_FUTURE_RESOLVER: manifest is stale")
    _sha256("Future resolver backend", str(manifest.get("backend_id", "")))
    expected_keys = [
        MprojDispatchKey.from_guest_id(item.guest_id, item.bindings_index).as_record()
        for item in cache.futures
    ]
    if (
        manifest.get("future_records") != len(cache.futures)
        or manifest.get("future_keys_digest") != stable_digest(expected_keys)
        or manifest.get("all_future_records_accounted") is not True
    ):
        raise MprojCacheError("MPROJ_E2_FUTURE_RESOLVER: Future accounting is stale")
    resolved = manifest.get("resolved_future_indices")
    rejected = manifest.get("rejected_futures")
    if (
        not isinstance(resolved, list)
        or resolved != sorted(set(resolved))
        or any(
            not isinstance(index, int) or not 0 <= index < len(cache.futures)
            for index in resolved
        )
        or not isinstance(rejected, list)
    ):
        raise MprojCacheError("MPROJ_E2_FUTURE_RESOLVER: resolution index is invalid")
    rejected_indices = [int(item.get("future_index", -1)) for item in rejected]
    if (
        rejected_indices != sorted(set(rejected_indices))
        or set(resolved) & set(rejected_indices)
        or sorted([*resolved, *rejected_indices]) != list(range(len(cache.futures)))
    ):
        raise MprojCacheError("MPROJ_E2_FUTURE_RESOLVER: accounting is incomplete")
    policy = manifest.get("policy") or {}
    required = (
        "existing_exact_fragment_checked_first",
        "uncached_target_executes_arm_source",
        "exact_arm_or_thumb_boundary_required",
        "exact_binding_profile_preserved",
        "bounded_unicorn_runner",
    )
    if not all(policy.get(name) is True for name in required) or policy.get(
        "raw_native_address_exposed"
    ) is not False:
        raise MprojCacheError("MPROJ_E2_FUTURE_RESOLVER: policy is incomplete")
    _sha256("Future target digest", str(manifest.get("future_targets_digest", "")))
    from .mproj_emulator import MprojUnicornBoundaryRunner

    expected = MprojUnicornBoundaryRunner(
        cache=cache,
        source_path=source_path,
        runtime_sha256=runtime_sha256,
    ).future_resolver_manifest()
    if manifest != expected:
        raise MprojCacheError(
            "MPROJ_E2_FUTURE_RESOLVER: manifest does not match the pinned runner"
        )
    return resolver_id, frozenset(resolved)


def _key_from_record(record: dict[str, Any]) -> MprojDispatchKey:
    return MprojDispatchKey.create(
        guest_pc=int(str(record["guest_pc"]), 0),
        isa_state=str(record["isa_state"]),
        bindings_index=int(record["bindings_index"]),
    )


def _sha256(name: str, value: str) -> None:
    if len(value) != 64:
        raise MprojCacheError(f"MPROJ_E2_IDENTITY: invalid {name} SHA-256")
    try:
        int(value, 16)
    except ValueError as error:
        raise MprojCacheError(
            f"MPROJ_E2_IDENTITY: invalid {name} SHA-256"
        ) from error

"""Turn one bounded candidate into a canonical function packet."""

from __future__ import annotations

import copy
import hashlib
from pathlib import Path
from typing import Any

from .errors import InputError
from .extract_decode import _decode_reachable
from .extract_elf import _executable_sections, _section_containing
from .extract_idioms import recover_owned_a32_branch_veneer_tables
from .extract_instructions import (
    _capstone_arm_mode, _direct_control_target, _is_conditional_branch, _is_return_instruction,
    _is_unconditional_branch, _pc_literal_address, _relocation_for_instruction,
    _writes_pc_indirectly,
)
from .extract_models import (
    _DecodeRejected, _DecodedFunction, _Entry, _Mapping, _RelocationEvidence, _Seed, _Symbol,
    _inferred_zero_sized_symbol_extent,
)
from .extract_render import (
    _data_label, _instruction_details, _local_label, _rejection, _render_canonical,
)
from .models import FunctionPacket


def _extract_function(
    *,
    elf: Any,
    module_id: str,
    symbol: _Symbol,
    mappings: list[_Mapping],
    relocations: dict[int, str],
    address_relocations: dict[int, _RelocationEvidence],
    address_names: dict[int, str],
    symbol_by_address: dict[int, str],
    capstone: Any,
    arm_const: Any,
    duplicate_symbol_names: set[str],
    decoded: _DecodedFunction | None = None,
    architecture: dict[str, Any] | None = None,
    known_noreturn_addresses: set[int] | frozenset[int] | None = None,
) -> FunctionPacket:
    section = elf.get_section(symbol.section_index)
    section_start = int(section["sh_addr"])
    executable_sections = _executable_sections(elf)
    start_offset = symbol.address - section_start
    if start_offset < 0 or start_offset + symbol.size > int(section["sh_size"]):
        raise _DecodeRejected("symbol range is outside its section")
    body = section.data()[start_offset : start_offset + symbol.size]
    if not body:
        raise _DecodeRejected("empty function body")

    if decoded is None:
        decoded = _decode_reachable(
            elf=elf,
            symbol=symbol,
            mappings=mappings,
            relocations=relocations,
            address_relocations=address_relocations,
            address_names=address_names,
            capstone=capstone,
            arm_const=arm_const,
            executable_sections=_executable_sections(elf),
            symbol_by_address=symbol_by_address,
            architecture=architecture,
            known_noreturn_addresses=known_noreturn_addresses,
        )
    if decoded.error:
        raise _DecodeRejected(decoded.error)
    entries = decoded.entries

    instruction_addresses = {
        entry.address for entry in entries if entry.kind == "instruction"
    }
    data_addresses = _covered_data_addresses(entries)
    local_labels: set[int] = {
        entry.address for entry in symbol.alternate_entries
    }
    calls: set[str] = set()
    globals_seen: set[str] = set()
    for entry in entries:
        globals_seen.update((entry.data_relocations or {}).values())
    instruction_records: list[dict[str, Any]] = []
    memory_accesses: list[dict[str, Any]] = []
    branch_fallthroughs: set[int] = set()
    has_switch = False
    has_indirect = False
    has_simd = False
    pic_references = decoded.evidence.get("pic_global_references", [])
    bounded_dispatch_offsets = {
        int(item["instruction_offset"])
        for item in decoded.evidence.get("jump_tables", [])
        if isinstance(item, dict) and "instruction_offset" in item
    }
    tail_target_symbols = {
        (
            int(item["target_section_index"]),
            int(item["target_section_offset"]),
        ): str(item["target_symbol"])
        for item in decoded.evidence.get("direct_tail_edges", [])
        if isinstance(item, dict)
        and isinstance(item.get("target_section_index"), int)
        and isinstance(item.get("target_section_offset"), int)
        and isinstance(item.get("target_symbol"), str)
    }
    pic_by_consumer = {
        int(item["consumer_instruction_offset"]): item
        for item in pic_references
        if isinstance(item, dict)
    }
    pic_literal_offsets = {
        int(item["literal_offset"])
        for item in pic_references
        if isinstance(item, dict)
    }
    globals_seen.update(
        str(item["symbol"])
        for item in pic_references
        if isinstance(item, dict) and item.get("symbol")
    )

    for entry in entries:
        if entry.kind != "instruction":
            continue
        instruction = entry.instruction
        relocation = _relocation_for_instruction(
            relocations, entry.address, entry.size
        )
        if relocation:
            entry.relocation = relocation

        direct_target = _direct_control_target(instruction, capstone, arm_const)
        is_call = instruction.group(capstone.CS_GRP_CALL)
        is_jump = instruction.group(capstone.CS_GRP_JUMP)
        if is_call or is_jump:
            if relocation:
                entry.target_label = relocation
                if is_call or _is_unconditional_branch(instruction.mnemonic):
                    calls.add(relocation)
            elif direct_target is None:
                if not _is_return_instruction(instruction, arm_const):
                    has_indirect = True
            else:
                direct_target &= ~1
                if direct_target in data_addresses:
                    raise _DecodeRejected("direct control flow targets embedded data")
                if symbol.address <= direct_target < symbol.address + symbol.size:
                    if direct_target not in instruction_addresses:
                        raise _DecodeRejected(
                            "direct branch target is not an instruction boundary"
                        )
                    local_labels.add(direct_target)
                    entry.target_label = _local_label(direct_target - symbol.address)
                else:
                    target_name = relocation or symbol_by_address.get(direct_target)
                    if not target_name:
                        containing = _section_containing(
                            executable_sections, direct_target
                        )
                        target_name = (
                            tail_target_symbols.get(
                                (
                                    int(containing[0]),
                                    direct_target - int(containing[1]),
                                )
                            )
                            if containing is not None
                            else None
                        ) or _anonymous_target(
                            (
                                str(containing[3])
                                if containing is not None
                                else section.name
                            ),
                            (
                                direct_target - int(containing[1])
                                if containing is not None
                                else direct_target - section_start
                            ),
                        )
                    entry.target_label = target_name
                    if is_call or _is_unconditional_branch(instruction.mnemonic):
                        calls.add(target_name)
            if is_jump and _is_conditional_branch(instruction.mnemonic):
                branch_fallthroughs.add(entry.address + entry.size)

        mnemonic = instruction.mnemonic.lower()
        instruction_offset = entry.address - symbol.address
        if instruction_offset in bounded_dispatch_offsets:
            has_switch = True
        elif mnemonic in {"tbb", "tbh"}:
            has_switch = True
            has_indirect = True
        if (
            _writes_pc_indirectly(instruction, arm_const)
            and instruction_offset not in bounded_dispatch_offsets
        ):
            has_indirect = True

        record, accesses, simd = _instruction_details(
            instruction=instruction,
            function_start=symbol.address,
            relocation=relocation,
            direct_label=entry.target_label,
            arm_const=arm_const,
        )
        instruction_records.append(record)
        pic_reference = pic_by_consumer.get(int(record["offset"]))
        if pic_reference is not None:
            record["symbolic_reference"] = str(pic_reference["symbol"])
            record["symbolic_reference_kind"] = str(pic_reference["kind"])
        memory_accesses.extend(accesses)
        has_simd = has_simd or simd

        if relocation and not (is_call or is_jump):
            globals_seen.add(relocation)
        literal_address = _pc_literal_address(instruction, entry.mode, arm_const)
        if literal_address is not None:
            literal_address &= ~3
            if literal_address in data_addresses:
                entry.literal_label = _data_label(literal_address - symbol.address)
                if literal_address - symbol.address not in pic_literal_offsets:
                    globals_seen.add(entry.literal_label)

    blocks = 1 + len(local_labels | branch_fallthroughs)
    source_isa = _source_isa(entries)
    canonical = _render_canonical(
        symbol=symbol,
        entries=entries,
        local_labels=local_labels,
        function_start=symbol.address,
    )
    embedded_data = [
        {
            "offset": entry.address - symbol.address,
            "size": entry.size,
            "bytes": (entry.data or b"").hex(),
            "relocations": {
                str(address - symbol.address): name
                for address, name in sorted((entry.data_relocations or {}).items())
            },
        }
        for entry in entries
        if entry.kind == "data"
    ]

    identity = _function_identity(
        symbol.name,
        symbol.section_index,
        start_offset,
        duplicate_symbol_names,
    )
    function_id = f"{module_id}:{identity}"
    return FunctionPacket(
        function_id=function_id,
        module_id=module_id,
        source_isa=source_isa,
        symbol=symbol.name,
        exported=symbol.exported,
        assembly=canonical,
        calls=sorted(calls),
        global_references=sorted(globals_seen),
        basic_blocks=max(blocks, 1),
        has_simd=has_simd,
        has_switch=has_switch,
        has_indirect_control_flow=has_indirect,
        has_variadic_call=False,
        decode_confidence=1.0,
        section=section.name,
        code_size=symbol.size,
        instructions=instruction_records,
        memory_accesses=memory_accesses,
        embedded_data=embedded_data,
        extraction_evidence=decoded.evidence,
    )


def _admit_reachable_with_deferred_unreachable(
    *,
    symbol: _Symbol,
    decoded: _DecodedFunction,
    mappings: list[_Mapping],
    settled: bool = False,
) -> _DecodedFunction:
    """Emit exact reachable code while quarantining entry-less cold bytes.

    Recursive descent has already proved which instructions are reachable from
    every admitted entry.  An otherwise successful decode may therefore keep
    a packet when its only failure is one or more unclaimed byte ranges, but
    only when no mapping symbol or independently proved alternate entry names
    any byte in those ranges.  The ranges remain explicit ownership blockers;
    this is partial-translation admission, not whole-module closure.

    ``settled`` says that discovery has finished, so no further entry can name
    the bytes. A named function is then admitted too: rejecting it would drop
    its reachable code as well, while a jump into the bytes only traps.
    """

    if decoded.error is None or "unexplained range" not in decoded.error:
        return decoded
    inferred_symbol = _inferred_zero_sized_symbol_extent(symbol)
    scoped_candidate = bool(
        (
            symbol.identity_source == "hidden"
            and (
                symbol.boundary_source == "next_entry_point"
                or (
                    symbol.boundary_source == "rejected_direct_call_extent"
                    and "direct_call" in symbol.seed_sources
                )
                or (
                    symbol.boundary_source == "native_activity_callback_deferred_extent"
                    and "native_activity_callback_pointer" in symbol.seed_sources
                )
            )
        )
        or inferred_symbol
        or "hash_bound_mproj_guest_pc" in symbol.seed_sources
        or any(
            proof.method == "hash_bound_mproj_guest_pc_v1"
            for proof in symbol.isa_state_proofs
        )
    )
    if not scoped_candidate and not (settled and symbol.boundary_source == "sized_symbol"):
        return decoded
    evidence = decoded.evidence
    failures = evidence.get("decode_failures")
    if (
        not isinstance(failures, list)
        or not failures
        or any("unexplained range" not in str(item) for item in failures)
    ):
        return decoded
    regions = evidence.get("regions")
    if not isinstance(regions, list):
        return decoded
    gaps = [
        item
        for item in regions
        if isinstance(item, dict) and item.get("kind") == "unexplained"
    ]
    if not gaps or not any(
        isinstance(item, dict) and item.get("kind") == "code"
        for item in regions
    ):
        return decoded

    # st_size=0 supplies an entry, not ownership through the next symbol.
    # Admit only a complete reachable prefix with an unclaimed trailing range;
    # interior holes in a named function still require independent evidence.
    if inferred_symbol and (
        len(gaps) != 1
        or regions[-1] != gaps[0]
        or int(gaps[0].get("offset", -1)) + int(gaps[0].get("size", 0)) != symbol.size
    ):
        return decoded

    alternate_addresses = {
        entry.address for entry in (*symbol.alternate_entries, *symbol.interior_entries)
    }
    mapping_addresses = {
        marker.address for marker in mappings if marker.kind in {"a", "t"}
    }
    for gap in gaps:
        relative = int(gap.get("offset", -1))
        size = int(gap.get("size", 0))
        start = symbol.address + relative
        end = start + size
        if (
            relative <= 0
            or size <= 0
            or relative + size > symbol.size
            or any(start <= address < end for address in alternate_addresses)
            or any(start <= address < end for address in mapping_addresses)
        ):
            return decoded

    admitted_evidence = copy.deepcopy(evidence)
    admitted_evidence["regions"] = [
        {
            **item,
            "kind": "deferred_unreachable",
            "evidence": "recursive_descent_unreachable_without_entry_evidence",
        }
        if isinstance(item, dict) and item.get("kind") == "unexplained"
        else item
        for item in regions
    ]
    admitted_evidence["deferred_diagnostics"] = list(failures)
    admitted_evidence.pop("decode_failures", None)
    contract = admitted_evidence.get("decoder_contract")
    if isinstance(contract, dict):
        contract["admitted"] = True
        contract["admission_scope"] = "reachable_code_only"
    coverage = admitted_evidence.get("coverage")
    if isinstance(coverage, dict):
        coverage["complete"] = False
        coverage["reachable_complete"] = True
        coverage["deferred_unreachable_size"] = sum(
            int(item["size"]) for item in gaps
        )
        coverage["deferred_unreachable_ranges"] = len(gaps)
    return _DecodedFunction(
        entries=decoded.entries,
        targets=decoded.targets,
        evidence=admitted_evidence,
        error=None,
    )


def _admit_aligned_a32_residual_lookup(
    *,
    elf: Any,
    symbol: _Symbol,
    decoded: _DecodedFunction,
    mappings: list[_Mapping],
    capstone: Any,
    architecture: dict[str, Any] | None,
) -> _DecodedFunction:
    """Materialize aligned A32 residual words behind an exact lookup gate.

    This is the bounded fallback for a proved ARM-mode function extent.  It
    never discovers an entry or sweeps Thumb: every complete four-byte word in
    one deferred range must decode as exactly one A32 instruction, and no ELF
    mapping entry may land inside the range.  Translation admission remains a
    separate per-instruction decision; the function-local lookup traps misses.
    """

    if decoded.error is not None or symbol.thumb is not False:
        return decoded
    # An unsized ELF entry does not establish ownership or ISA for later,
    # unreachable bytes. Keep that tail excluded from residual materialization.
    if _inferred_zero_sized_symbol_extent(symbol):
        return decoded
    regions = decoded.evidence.get("regions")
    if not isinstance(regions, list):
        return decoded
    deferred = [
        item
        for item in regions
        if isinstance(item, dict) and item.get("kind") == "deferred_unreachable"
    ]
    if not deferred:
        return decoded
    mapping_addresses = {
        marker.address for marker in mappings if marker.kind in {"a", "t", "d"}
    }
    section = elf.get_section(symbol.section_index)
    if section is None:
        return decoded
    section_start = int(section["sh_addr"])
    section_offset = symbol.address - section_start
    body = section.data()[section_offset : section_offset + symbol.size]
    decoder_mode, selected_features = _capstone_arm_mode(
        capstone,
        path_mode="arm",
        architecture=architecture,
    )
    decoder = capstone.Cs(capstone.CS_ARCH_ARM, decoder_mode)
    decoder.detail = True
    decoder.skipdata = False

    additions: list[_Entry] = []
    admitted_ranges: set[tuple[int, int]] = set()
    for gap in deferred:
        relative = int(gap.get("offset", -1))
        size = int(gap.get("size", 0))
        start = symbol.address + relative
        end = start + size
        if (
            relative <= 0
            or size <= 0
            or relative + size > symbol.size
            or start % 4
            or size % 4
            or any(start <= address < end for address in mapping_addresses)
        ):
            continue
        decoded_run: list[_Entry] = []
        run_start: int | None = None
        for offset in range(relative, relative + size, 4):
            address = symbol.address + offset
            instructions = list(
                decoder.disasm(body[offset : offset + 4], address, count=1)
            )
            if (
                len(instructions) != 1
                or int(instructions[0].address) != address
                or int(instructions[0].size) != 4
            ):
                if decoded_run and run_start is not None:
                    additions.extend(decoded_run)
                    admitted_ranges.add((run_start, offset - run_start))
                decoded_run = []
                run_start = None
                continue
            if run_start is None:
                run_start = offset
            decoded_run.append(
                _Entry(
                    address=address,
                    size=4,
                    kind="instruction",
                    mode="arm",
                    instruction=instructions[0],
                    evidence="aligned_a32_residual_lookup",
                )
            )
        if decoded_run and run_start is not None:
            additions.extend(decoded_run)
            admitted_ranges.add((run_start, relative + size - run_start))
    if not additions:
        return decoded

    evidence = copy.deepcopy(decoded.evidence)
    expanded_regions: list[dict[str, Any]] = []
    for item in regions:
        if not isinstance(item, dict) or item.get("kind") != "deferred_unreachable":
            expanded_regions.append(item)
            continue
        item_start = int(item.get("offset", -1))
        item_end = item_start + int(item.get("size", 0))
        runs = sorted(
            (start, start + size)
            for start, size in admitted_ranges
            if item_start <= start < start + size <= item_end
        )
        cursor = item_start
        for run_start, run_end in runs:
            if cursor < run_start:
                expanded_regions.append(
                    {**item, "offset": cursor, "size": run_start - cursor}
                )
            expanded_regions.append(
                {
                    **item,
                    "offset": run_start,
                    "size": run_end - run_start,
                    "kind": "code",
                    "evidence": "aligned_a32_residual_lookup",
                }
            )
            cursor = run_end
        if cursor < item_end:
            expanded_regions.append(
                {**item, "offset": cursor, "size": item_end - cursor}
            )
    evidence["regions"] = expanded_regions
    evidence["aligned_a32_residual_lookup"] = {
        "mode": "arm",
        "word_size": 4,
        "dispatch_scope": "exact_pc_within_function",
        "miss_action": "SR_UNOWNED",
        "lowering_admission": "per_instruction_fail_closed",
        "ranges": [
            {"offset": offset, "size": size}
            for offset, size in sorted(admitted_ranges)
        ],
    }
    contract = evidence.get("decoder_contract")
    if isinstance(contract, dict):
        contract["admission_scope"] = "reachable_plus_aligned_a32_residual_lookup"
        contract["capstone_mode_features"] = sorted(
            {
                *contract.get("capstone_mode_features", []),
                *selected_features,
            }
        )
    coverage = evidence.get("coverage")
    admitted_size = sum(size for _, size in admitted_ranges)
    if isinstance(coverage, dict):
        coverage["explained_size"] = int(coverage.get("explained_size", 0)) + admitted_size
        coverage["aligned_a32_residual_size"] = admitted_size
        coverage["aligned_a32_residual_ranges"] = len(admitted_ranges)
        remaining = sum(
            int(item.get("size", 0))
            for item in evidence["regions"]
            if isinstance(item, dict) and item.get("kind") == "deferred_unreachable"
        )
        coverage["deferred_unreachable_size"] = remaining
        coverage["deferred_unreachable_ranges"] = sum(
            1
            for item in evidence["regions"]
            if isinstance(item, dict) and item.get("kind") == "deferred_unreachable"
        )
        coverage["complete"] = remaining == 0
    entries = sorted([*decoded.entries, *additions], key=lambda item: (item.address, item.kind))
    # Residual admission runs after reachable CFG analysis. Refresh semantic
    # facts for its new code instead of serializing byte ownership alone.
    from capstone import arm as arm_const
    tables = evidence.setdefault('jump_tables', [])
    tables.extend(recover_owned_a32_branch_veneer_tables(
        entries=entries, body=body, function_start=symbol.address,
        function_end=symbol.address+symbol.size, capstone=capstone, arm_const=arm_const,
        entry_addresses=[symbol.address, *(e.address for e in symbol.alternate_entries)],
        existing=tables))
    tables.sort(key=lambda t: t['instruction_offset'])
    return _DecodedFunction(
        entries=entries,
        targets=decoded.targets,
        evidence=evidence,
        error=None,
    )


def _attach_landing_pads(
    path: Path,
    candidates: dict[tuple[int, int], _Symbol],
    exidx_seeds: list[_Seed],
    rejected: list[dict[str, Any]],
    module_id: str,
) -> None:
    """Record each generic-model function's LSDA landing pads on its unwind evidence.

    The pads are control-flow roots for recursive descent (the personality
    resumes there); without them, pad code after a normal return is an
    unexplained range.  An LSDA that cannot be proved adds no roots, so the
    affected bytes stay unexplained and fail closed.
    """

    from .sr_eh import analyze_exception_tables

    try:
        analysis = analyze_exception_tables(path)
    except InputError as failure:
        rejected.append(_rejection(
            module_id, None, "unsupported_decode", f"landing-pad analysis failed: {failure}",
        ))
        return
    seeded = {(seed.section_index, seed.address): seed for seed in exidx_seeds}
    for key, candidate in candidates.items():
        item = analysis.functions.get(candidate.address)
        if item is None or key not in seeded or candidate.unwind is None:
            continue
        if candidate.unwind.get("kind") != "extab":
            continue
        candidate.unwind = {**candidate.unwind, "landing_pads": list(item.pads)}


def _function_identity(
    symbol: str,
    section_index: int,
    section_offset: int,
    duplicate_symbol_names: set[str],
) -> str:
    if symbol not in duplicate_symbol_names:
        return symbol
    return f"{symbol}#section_{section_index}_{section_offset:x}"


def _require_complete_decode(decoded: list[Any], start: int, end: int) -> None:
    cursor = start
    for instruction in decoded:
        if int(instruction.address) != cursor or int(instruction.size) <= 0:
            raise _DecodeRejected("disassembly is not contiguous")
        cursor += int(instruction.size)
    if cursor != end:
        raise _DecodeRejected(
            f"decoder consumed {cursor - start} of {end - start} code bytes"
        )


def _covered_data_addresses(entries: list[_Entry]) -> set[int]:
    result: set[int] = set()
    for entry in entries:
        if entry.kind == "data":
            result.update(range(entry.address, entry.address + entry.size))
    return result


def _source_isa(entries: list[_Entry]) -> str:
    thumb_entries = [
        item for item in entries if item.kind == "instruction" and item.mode == "thumb"
    ]
    arm_entries = [
        item for item in entries if item.kind == "instruction" and item.mode == "arm"
    ]
    if thumb_entries and arm_entries:
        raise _DecodeRejected("mixed ARM/Thumb function bodies are not supported")
    if arm_entries:
        return "arm"
    return "thumb2" if any(item.size == 4 for item in thumb_entries) else "thumb1"


def _anonymous_target(section: str, relative: int) -> str:
    if relative >= 0:
        cleaned = section.strip(".").replace(".", "_") or "section"
        return f"sub_{cleaned}_{relative:x}"
    digest = hashlib.sha256(f"{section}:{relative}".encode()).hexdigest()[:10]
    return f"external_{digest}"

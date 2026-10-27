"""Strict ARM ELF extraction and canonicalization."""

from __future__ import annotations

import copy
import hashlib
import heapq
from collections import Counter, defaultdict
from contextlib import ExitStack
import time
from dataclasses import replace
from pathlib import Path
from typing import Any, Callable

from .errors import DependencyError, InputError
from . import extract_decode as _extract_decode
from .extract_decode import (
    _ARM_V8_ARCH_VALUES,
    _GOT_ADDRESS_RELOCATIONS,
    _KNOWN_NORETURN_CALLS,
    _a32_mov_lr_pc_call_predecessor,
    _arm_condition_name,
    _base_symbol_name,
    _balanced_tail_epilogue_proof,
    _bounded_a32_add_jump_table,
    _bounded_thumb_jump_table,
    _candidate_entry_evidence,
    _candidate_ownership_contract,
    _capstone_arm_mode,
    _control_target_mode,
    _data_entries_from_roles,
    _decode_preflight_error,
    _decode_reachable,
    _decode_reachable_known_mode,
    _direct_control_target,
    _evidence_regions,
    _hidden_name,
    _instruction_is_conditional,
    _instruction_register_access,
    _is_conditional_branch,
    _is_it_instruction,
    _is_return_instruction,
    _is_unconditional_branch,
    _mapping_spans,
    _memory_width,
    _multi_stack_registers,
    _padding_evidence,
    _pc_literal_address,
    _prove_direct_tail_entries,
    _prove_indexed_pc_got_references,
    _relocation_for_instruction,
    _seed_confidence,
    _single_architecture_attribute,
    _stack_adjustment,
    _stack_return_details,
    _unowned_ranges,
    _writes_pc_indirectly,
)
from .extract_isa import (
    _decoder_contract,
    _entry_mode_proof,
    _mode_evidence_sources,
    _validate_external_isa_state_evidence,
)
from .extract_render import (
    _data_label,
    _deduplicate_rejections,
    _instruction_details,
    _local_label,
    _rejection,
    _render_canonical,
    _replace_structured_target,
    _stable_arm_operand,
)
from .extract_elf import (
    _collect_exidx_seeds,
    _collect_relocations,
    _collect_symbols,
    _mapping_kind_at,
    _section_containing,
    _signed_prel31,
    _unwind_evidence,
)
from .extract_models import (
    _DecodeRejected,
    _DecodedFunction,
    _DiscoveredTarget,
    _Entry,
    _EntryPoint,
    _IsaStateProof,
    _Mapping,
    _RelocationEvidence,
    _Seed,
    _Symbol,
)
from .io import sha256_file
from .models import FunctionPacket


_ARM_RELOCATION_NAMES = {
    2: "R_ARM_ABS32",
    21: "R_ARM_GLOB_DAT",
    22: "R_ARM_JUMP_SLOT",
    23: "R_ARM_RELATIVE",
    38: "R_ARM_TARGET1",
}

_ARM_ATTRIBUTE_TAGS = {
    "TAG_CPU_NAME",
    "TAG_CPU_ARCH",
    "TAG_CPU_ARCH_PROFILE",
    "TAG_ARM_ISA_USE",
    "TAG_THUMB_ISA_USE",
    "TAG_FP_ARCH",
    "TAG_ADVANCED_SIMD_ARCH",
    "TAG_DIV_USE",
    "TAG_MP_EXTENSION_USE",
    "TAG_VIRTUALIZATION_USE",
}
_ARM_PROFILE_NAMES = {65: "application", 77: "microcontroller", 82: "realtime"}


def scan_elf(
    path: Path,
    *,
    packet_sink: Callable[[dict[str, Any]], None] | None = None,
    isa_state_evidence: dict[str, Any] | None = None,
    runtime_reference: tuple[Path, Path] | None = None,
    progress: Callable[[str, dict[str, Any]], None] | None = None,
    workers: int = 1,
) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    """Extract every strictly bounded function from an ELF32 ARM file."""

    def report_scan(detail: dict[str, Any]) -> None:
        if progress is None:
            return
        try:
            progress("scan", detail)
        except Exception:
            # Progress transport is explicitly best-effort and must not alter
            # extraction results or turn a healthy local scan into a failure.
            pass

    if workers < 1:
        raise ValueError("decode workers must be positive")
    capstone, arm_const, elf_types = _load_dependencies()
    ELFFile, SymbolTableSection, RelocationSection = elf_types

    if not path.is_file():
        raise InputError(f"input ELF does not exist: {path}")

    module_hash = sha256_file(path)
    module_id = f"{path.name}:{module_hash[:12]}"
    functions: list[dict[str, Any]] = []
    rejected: list[dict[str, Any]] = []

    with path.open("rb") as handle, ExitStack() as resources:
        elf = ELFFile(handle)
        if elf.elfclass != 32 or elf.header["e_machine"] != "EM_ARM":
            raise InputError(f"{path} is not a 32-bit ARM ELF")
        if not elf.little_endian:
            raise InputError("big-endian ARM ELF files are not supported in the MVP")

        architecture = _arm_architecture_contract(elf)
        external_isa_states = _validate_external_isa_state_evidence(
            elf=elf,
            module_hash=module_hash,
            evidence=isa_state_evidence,
        )

        symbols, zero_sized, mappings, address_names = _collect_symbols(
            elf, SymbolTableSection
        )
        relocations = _collect_relocations(
            elf, RelocationSection, SymbolTableSection
        )
        address_relocations = _collect_address_relocations(
            elf, RelocationSection, SymbolTableSection
        )
        known_control_names = dict(address_names)
        known_control_names.update(
            _collect_plt_symbols(elf, RelocationSection, SymbolTableSection)
        )
        exidx_seeds, exidx_issues = _collect_exidx_seeds(
            elf, RelocationSection, SymbolTableSection, mappings
        )
        pointer_seeds = _collect_relocated_code_pointer_seeds(
            elf, address_relocations
        )
        for issue in exidx_issues:
            rejected.append(
                _rejection(module_id, None, "unsupported_decode", issue)
            )

        candidates, candidate_issues = _initial_candidates(
            elf=elf,
            symbols=symbols,
            zero_sized=zero_sized,
            entry_seeds=[*exidx_seeds, *pointer_seeds],
            mappings=mappings,
        )
        _apply_external_isa_state_evidence(candidates, external_isa_states)
        _attach_landing_pads(path, candidates, exidx_seeds, rejected, module_id)
        runtime_states = {}
        if runtime_reference is not None:
            from .extract_runtime import validate_runtime_matches
            runtime_states, _runtime_rejections = validate_runtime_matches(elf, *runtime_reference)
            _apply_runtime_layout_evidence(candidates, runtime_states)
            # Preserve established packet identities; transfer only missing
            # entry state, after complete relocation replay at this boundary.
            runtime_states = {
                key: proof for key, proof in runtime_states.items()
                if (candidate := candidates.get((key[0], int(elf.get_section(key[0])["sh_addr"])+key[1]))) is not None
                and candidate.thumb is None
            }
            _apply_external_isa_state_evidence(candidates, runtime_states)
        for symbol, reason, entry_evidence in candidate_issues:
            rejected.append(
                _rejection(
                    module_id,
                    symbol,
                    "unsupported_decode",
                    reason,
                    entry_evidence=entry_evidence,
                )
            )

        report_scan(
            {
                "phase": "candidate_discovery",
                "items_completed": 0,
                "items_total": 32,
                "progress": 0.0,
            }
        )

        capstone_sections = _executable_sections(elf)
        compact_unwind_words = _linked_compact_unwind_words(
            elf, capstone_sections
        )
        from .extract_unwind_frames import linked_compact_unwind_programs
        compact_unwind_programs = linked_compact_unwind_programs(elf, capstone_sections)
        allocated_data_ranges = _allocated_nonexecutable_ranges(elf)
        known_noreturn_addresses: set[int] = set()
        from .extract_execution import DecodeExecutor, compact_decode
        discovery_cache = _DecodeDependencyCache()
        executor = DecodeExecutor(path, dict(
            mappings=mappings, relocations=relocations,
            address_relocations=address_relocations, address_names=address_names,
            executable_sections=capstone_sections, symbol_by_address=known_control_names,
            architecture=architecture), workers)
        resources.callback(executor.close)
        for _round in range(32):
            ranged = _assign_candidate_ranges(elf, candidates)
            discovery_cache.prune(
                {_decode_cache_key(symbol) for symbol in ranged}
            )
            _recover_a32_branch_stub_states(
                elf=elf,
                candidates=candidates,
                ranged=ranged,
            )
            _recover_pc_relative_control_consensus_states(
                elf=elf,
                candidates=candidates,
                ranged=ranged,
                mappings=mappings,
                executable_sections=capstone_sections,
                known_control_names=known_control_names,
            )
            _recover_ehabi_thumb_frame_states(
                elf=elf,
                candidates=candidates,
                ranged=ranged,
                compact_unwind_words=compact_unwind_words,
            )
            _recover_ehabi_a32_frame_states(
                elf=elf,
                candidates=candidates,
                ranged=ranged,
                compact_unwind_words=compact_unwind_words,
            )
            _recover_ehabi_a32_stack_frame_states(
                elf=elf,
                candidates=candidates,
                ranged=ranged,
                compact_unwind_words=compact_unwind_words,
                compact_unwind_programs=compact_unwind_programs,
                address_relocations=address_relocations,
                known_control_names=known_control_names,
            )
            _recover_a32_pc_relative_literal_tail_states(
                elf=elf,
                candidates=candidates,
                ranged=ranged,
                mappings=mappings,
                executable_sections=capstone_sections,
                known_control_names=known_control_names,
                allocated_data_ranges=allocated_data_ranges,
            )
            discovered: set[_DiscoveredTarget] = set()
            structurally_noreturn: set[int] = set()
            known_control_states = _known_control_states(
                candidates=candidates,
                mappings=mappings,
                executable_sections=capstone_sections,
                known_control_names=known_control_names,
            )
            # Only changed exact ranges and dependency-invalidated callers decode.
            # Cached compact facts survive round barriers and final rendering.
            worklist = [symbol for symbol in ranged
                        if discovery_cache.peek(_decode_cache_key(symbol)) is None]
            parallel = workers > 1 and len(worklist) >= 128
            prepared = iter(executor.decode(worklist, known_noreturn_addresses)) if parallel else None
            work_bytes = sum(max(1, symbol.size) for symbol in worklist)
            decoded_bytes = 0
            round_started = time.monotonic()
            discovery_step = max(1, len(ranged) // 100)
            for discovery_index, symbol in enumerate(ranged, 1):
                cache_key = _decode_cache_key(symbol)
                decoded = discovery_cache.get(cache_key)
                if decoded is None:
                    if prepared is not None:
                        decoded_symbol, decoded = next(prepared)
                        if _decode_cache_key(decoded_symbol) != cache_key:
                            raise RuntimeError("source decode worker order differs")
                    else:
                        decoded = _extract_decode._decode_reachable(
                            elf=elf,
                            symbol=symbol,
                            mappings=mappings.get(symbol.section_index, []),
                            relocations=relocations.get(symbol.section_index, {}),
                            address_relocations=address_relocations,
                            address_names=address_names,
                            capstone=capstone,
                            arm_const=arm_const,
                            executable_sections=capstone_sections,
                            symbol_by_address=known_control_names,
                            architecture=architecture,
                            known_noreturn_addresses=known_noreturn_addresses,
                        )
                    decoded = compact_decode(decoded)
                    decoded_bytes += max(1, symbol.size)
                    discovery_cache.put(cache_key, decoded)
                discovered.update(decoded.targets)
                tail_target = _recover_unexplained_tail_entry(
                    elf=elf,
                    symbol=symbol,
                    decoded=decoded,
                    known_states=known_control_states,
                    capstone=capstone,
                    arm_const=arm_const,
                    compact_unwind_words=compact_unwind_words,
                )
                if tail_target is not None:
                    discovered.add(tail_target)
                if decoded.evidence.get("control_exit_summary", {}).get(
                    "proved_noreturn", False
                ):
                    structurally_noreturn.add(symbol.address)
                structurally_noreturn.update(
                    symbol.address + int(offset)
                    for offset in decoded.evidence.get(
                        "control_exit_summary", {}
                    ).get("local_noreturn_entry_offsets", [])
                )
                if (
                    discovery_index % discovery_step == 0
                    or discovery_index == len(ranged)
                ):
                    round_fraction = discovery_index / len(ranged)
                    report_scan(
                        {
                            "phase": "candidate_discovery_decode",
                            "round": _round + 1,
                            "items_completed": discovery_index,
                            "items_total": len(ranged),
                            "progress": 50.0 * (
                                1.0
                                - 0.1 ** (_round + round_fraction)
                            ),
                            "candidates": len(ranged),
                            "decode_worklist": len(worklist),
                            "cpus_active": min(workers, len(worklist)) if parallel else 1,
                            "cpus_total": workers,
                            "eta_scope": "phase",
                            "eta": ((time.monotonic() - round_started) *
                                    (work_bytes - decoded_bytes) / decoded_bytes) if decoded_bytes else None,
                            "cache_hits": discovery_cache.round_hits,
                            "cache_misses": discovery_cache.round_misses,
                        }
                    )
            report_scan(
                {
                    "phase": "candidate_discovery",
                    "eta_scope": "phase",
                    "eta": None,
                    "round": _round + 1,
                    "items_completed": _round + 1,
                    "items_total": 32,
                    "progress": 50.0 * (1.0 - 0.1 ** (_round + 1)),
                    "candidates": len(ranged),
                    "cache_hits": discovery_cache.round_hits,
                    "cache_misses": discovery_cache.round_misses,
                    "seconds": round(time.monotonic() - round_started, 3),
                    "decode_worklist": len(worklist),
                    "workers": workers if parallel else 1,
                }
            )
            added, issues = _merge_discovered_targets(
                elf=elf,
                candidates=candidates,
                targets=discovered,
            )
            _apply_external_isa_state_evidence(candidates, external_isa_states)
            _apply_external_isa_state_evidence(candidates, runtime_states)
            new_noreturn = structurally_noreturn - known_noreturn_addresses
            if new_noreturn:
                known_noreturn_addresses.update(new_noreturn)
                discovery_cache.invalidate_targets(new_noreturn)
            if added:
                # Acquiring an exact name can only change this one otherwise
                # complete boundary proof; all other call labels are rebound
                # while the final packet is rendered.
                discovery_cache.invalidate_errors(
                    {"reachable control flow falls through the function boundary"}
                )
            for symbol, reason in issues:
                rejected.append(
                    _rejection(
                        module_id,
                        symbol,
                        "unsupported_decode",
                        reason,
                    )
                )
            if not added and not new_noreturn:
                break
        else:
            rejected.append(
                _rejection(
                    module_id,
                    None,
                    "unsupported_decode",
                    "direct-call discovery did not converge",
                )
            )

        ranged = _assign_candidate_ranges(elf, candidates)
        if not ranged:
            rejected.append(
                _rejection(
                    module_id,
                    None,
                    "unsupported_decode",
                    "no exact function entry points were found",
                )
            )
            return functions, _deduplicate_rejections(rejected)

        report_scan(
            {
                "phase": "function_decode",
                "items_completed": 0,
                "items_total": len(ranged),
                "progress": 50.0,
            }
        )

        symbol_by_address = dict(known_control_names)
        symbol_by_address.update(
            {item.address: item.name for item in ranged}
        )
        symbol_by_address.update(
            {
                entry.address: entry.name
                for item in ranged
                for entry in item.alternate_entries
            }
        )
        duplicate_symbol_names = {
            name
            for name, count in Counter(item.name for item in ranged).items()
            if count > 1
        }

        final_redecodes = 0
        decode_started = time.monotonic()
        decode_step = max(1, len(ranged) // 100)
        from .sr_callback_recovery import CallbackRecoveryIndex
        from .sr_dispatch_recovery import DispatchRecoveryIndex
        from .extract_recovery import DirectCallRecoveryIndex
        callback_index = CallbackRecoveryIndex(elf, module_id)
        dispatch_index = DispatchRecoveryIndex(elf, module_id)
        direct_call_index = DirectCallRecoveryIndex(elf, module_id)
        for decode_index, symbol in enumerate(ranged, 1):
            # Discovery decodes intentionally use only names known at that
            # round. Re-decode once against the complete fixed-point symbol
            # and no-return indexes so packet evidence cannot inherit stale
            # entry proofs or an earlier caller-reachability model.
            final_decode = discovery_cache.peek(_decode_cache_key(symbol))
            # Candidate names are rebound while rendering the packet.  The
            # only decode decision that can change merely because a newly
            # discovered entry acquired a name is the exact shared-tail
            # fallthrough proof, so keep that narrow retry and reuse every
            # other fixed-point decode.
            if (
                final_decode is not None
                and final_decode.error
                == "reachable control flow falls through the function boundary"
            ):
                final_decode = None
            if final_decode is None:
                final_redecodes += 1
                final_decode = _extract_decode._decode_reachable(
                    elf=elf,
                    symbol=symbol,
                    mappings=mappings.get(symbol.section_index, []),
                    relocations=relocations.get(symbol.section_index, {}),
                    address_relocations=address_relocations,
                    address_names=address_names,
                    capstone=capstone,
                    arm_const=arm_const,
                    executable_sections=capstone_sections,
                    symbol_by_address=symbol_by_address,
                    architecture=architecture,
                    known_noreturn_addresses=known_noreturn_addresses,
                )
            final_decode = _admit_reachable_with_deferred_unreachable(
                symbol=symbol,
                decoded=final_decode,
                mappings=mappings.get(symbol.section_index, []),
            )
            final_decode = _admit_aligned_a32_residual_lookup(
                elf=elf,
                symbol=symbol,
                decoded=final_decode,
                mappings=mappings.get(symbol.section_index, []),
                capstone=capstone,
                architecture=architecture,
            )
            try:
                packet = _extract_function(
                    elf=elf,
                    module_id=module_id,
                    symbol=symbol,
                    mappings=mappings.get(symbol.section_index, []),
                    relocations=relocations.get(symbol.section_index, {}),
                    address_relocations=address_relocations,
                    address_names=address_names,
                    symbol_by_address=symbol_by_address,
                    capstone=capstone,
                    arm_const=arm_const,
                    duplicate_symbol_names=duplicate_symbol_names,
                    decoded=final_decode,
                    architecture=architecture,
                    known_noreturn_addresses=known_noreturn_addresses,
                )
            except _DecodeRejected as error:
                rejected.append(
                    _rejection(
                        module_id,
                        symbol.name,
                        "unsupported_decode",
                        str(error),
                        entry_evidence=final_decode.evidence,
                    )
                )
                continue
            packet_document = packet.to_dict()
            callback_index.add_packet(packet_document)
            dispatch_index.add_packet(packet_document)
            direct_call_index.add_packet(packet_document)
            if packet_sink is None:
                functions.append(packet_document)
            else:
                packet_sink(packet_document)
            if decode_index % decode_step == 0 or decode_index == len(ranged):
                report_scan(
                    {
                        "phase": "function_decode",
                        "items_completed": decode_index,
                        "items_total": len(ranged),
                        "progress": 50.0 + (
                            decode_index * 49.0 / len(ranged)
                        ),
                        "eta_scope": "phase",
                        "eta": ((time.monotonic() - decode_started) *
                                (len(ranged) - decode_index) / decode_index),
                        "cpus_active": 1,
                        "cpus_total": workers,
                        "functions": len(functions),
                        "rejected_decode": len(rejected),
                    }
                )

        report_scan({'phase': 'callback_branch_recovery', 'progress': 99.0})
        for packet_document in callback_index.recover():
            dispatch_index.add_packet(packet_document)
            direct_call_index.add_packet(packet_document)
            if packet_sink is None:
                functions.append(packet_document)
            else:
                packet_sink(packet_document)

        report_scan({'phase': 'direct_dispatch_recovery', 'progress': 99.5})
        for packet_document in dispatch_index.recover(rejected):
            direct_call_index.add_packet(packet_document)
            if packet_sink is None:
                functions.append(packet_document)
            else:
                packet_sink(packet_document)

        report_scan({'phase': 'private_direct_call_recovery', 'progress': 99.8})
        for packet_document in direct_call_index.recover(rejected):
            if packet_sink is None:
                functions.append(packet_document)
            else:
                packet_sink(packet_document)

        report_scan(
            {
                "phase": "complete",
                "final_redecodes": final_redecodes,
                "items_completed": len(ranged),
                "items_total": len(ranged),
                "progress": 100.0,
                "functions": len(functions),
                "rejected_decode": len(rejected),
            }
        )

    return functions, _deduplicate_rejections(rejected)


def _decode_cache_key(
    symbol: _Symbol,
) -> tuple[Any, ...]:
    """Identify one exact candidate range and its established ISA state."""

    return (
        symbol.section_index,
        symbol.address,
        symbol.size,
        symbol.thumb,
        symbol.identity_source,
        symbol.boundary_source,
        symbol.seed_sources,
        symbol.state_conflicts,
        symbol.alternate_entries,
        symbol.isa_state_proofs,
        symbol.runtime_layout,
        symbol.interior_entries,
    )


def _runtime_layout_for_bounded_size(
    layout: tuple[Any, ...],
    size: int,
) -> tuple[Any, ...]:
    """Retain a validated runtime layout only as a complete range prefix.

    Zero-sized discovery candidates acquire their range later. A newly found
    entry may shorten the validated object range, which invalidates transfer.
    A longer coalesced range may retain the layout only for the exact matched
    prefix; its suffix remains unsupported without separate evidence.
    """

    cursor = 0
    for region in layout:
        if int(region.offset) != cursor or int(region.size) <= 0:
            return ()
        cursor += int(region.size)
    return layout if layout and cursor <= int(size) else ()


class _DecodeDependencyCache:
    """Per-run decode cache with reverse target dependencies.

    A new no-return fact affects only callers of that exact entry.  Keeping a
    reverse index avoids the former whole-module cache clear on every fixed-
    point round and also lets stale candidate ranges be dropped deterministically.
    Capstone instruction details are large, so retain a bounded working set.
    Overflow decodes are recomputed normally rather than replacing cached facts
    or changing admission. Keep admitted records until explicit invalidation:
    evicting the oldest on each insertion would thrash on repeated sorted scans.
    """

    def __init__(self, *, max_entries: int = 4_194_304, max_records: int = 65_536) -> None:
        if max_entries < 0 or max_records < 0:
            raise ValueError("decode cache budgets must be nonnegative")
        self._max_entries = max_entries
        self._max_records = max_records
        self._entry_count = 0
        self._records: dict[tuple[Any, ...], _DecodedFunction] = {}
        self._dependencies: dict[tuple[Any, ...], set[int]] = {}
        self._dependents: dict[int, set[tuple[Any, ...]]] = defaultdict(set)
        self.round_hits = 0
        self.round_misses = 0

    def get(self, key: tuple[Any, ...]) -> _DecodedFunction | None:
        value = self._records.get(key)
        if value is None:
            self.round_misses += 1
        else:
            self.round_hits += 1
        return value

    def peek(self, key: tuple[Any, ...]) -> _DecodedFunction | None:
        return self._records.get(key)

    def put(self, key: tuple[Any, ...], decoded: _DecodedFunction) -> None:
        self._evict(key)
        if (
            len(self._records) >= self._max_records
            or self._entry_count + len(decoded.entries) > self._max_entries
        ):
            return
        self._records[key] = decoded
        self._entry_count += len(decoded.entries)
        dependencies = {int(item.address) for item in decoded.targets}
        self._dependencies[key] = dependencies
        for address in dependencies:
            self._dependents[address].add(key)

    def begin_round(self) -> None:
        self.round_hits = 0
        self.round_misses = 0

    def prune(self, active: set[tuple[Any, ...]]) -> int:
        removed = 0
        for key in set(self._records) - active:
            self._evict(key)
            removed += 1
        self.begin_round()
        return removed

    def invalidate_targets(self, addresses: set[int]) -> int:
        affected = set()
        for address in addresses:
            affected.update(self._dependents.get(int(address), ()))
        for key in affected:
            self._evict(key)
        return len(affected)

    def invalidate_errors(self, errors: set[str]) -> int:
        affected = [
            key
            for key, decoded in self._records.items()
            if decoded.error in errors
        ]
        for key in affected:
            self._evict(key)
        return len(affected)

    def _evict(self, key: tuple[Any, ...]) -> None:
        decoded = self._records.pop(key, None)
        if decoded is not None:
            self._entry_count -= len(decoded.entries)
        for address in self._dependencies.pop(key, ()):
            dependents = self._dependents.get(address)
            if dependents is None:
                continue
            dependents.discard(key)
            if not dependents:
                self._dependents.pop(address, None)


def _load_dependencies() -> tuple[Any, Any, tuple[Any, Any, Any]]:
    try:
        import capstone
        from capstone import arm_const
        from .elf_index import IndexedELFFile as ELFFile
        from elftools.elf.relocation import RelocationSection
        from elftools.elf.sections import SymbolTableSection
    except ImportError as error:
        raise DependencyError(
            "scan requires capstone and pyelftools; install the armport package"
        ) from error
    return capstone, arm_const, (ELFFile, SymbolTableSection, RelocationSection)


def _arm_architecture_contract(elf: Any) -> dict[str, Any]:
    """Capture the ELF assumptions that constrain ARM instruction decoding."""

    collected: dict[str, set[int | str]] = {}
    attribute_sections = 0
    parse_errors: list[str] = []
    for section in elf.iter_sections():
        if section.name != ".ARM.attributes" or not hasattr(
            section, "iter_subsections"
        ):
            continue
        attribute_sections += 1
        try:
            for subsection in section.iter_subsections():
                header = getattr(subsection, "header", {})
                vendor = (
                    header.get("vendor_name") if hasattr(header, "get") else None
                )
                if vendor not in {"aeabi", None}:
                    continue
                for scope in subsection.iter_subsubsections():
                    for attribute in scope.iter_attributes():
                        tag = str(attribute.tag)
                        if tag in _ARM_ATTRIBUTE_TAGS:
                            collected.setdefault(tag, set()).add(attribute.value)
        except Exception as error:  # pyelftools exposes several parser errors
            parse_errors.append(type(error).__name__)

    attributes: dict[str, int | str | list[int | str]] = {}
    conflicts: list[str] = []
    for tag, raw_values in sorted(collected.items()):
        values = sorted(raw_values, key=lambda item: (str(type(item)), str(item)))
        attributes[tag] = values[0] if len(values) == 1 else values
        if len(values) > 1:
            conflicts.append(tag)
    profile = attributes.get("TAG_CPU_ARCH_PROFILE")
    profile_name = (
        _ARM_PROFILE_NAMES.get(profile, f"unknown:{profile}")
        if isinstance(profile, int) and profile
        else "unspecified"
    )
    return {
        "schema_version": 1,
        "machine": "EM_ARM",
        "elf_class": 32,
        "endianness": "little",
        "e_flags": int(elf.header["e_flags"]),
        "attribute_source": (
            "aeabi_file_attributes" if attributes else "elf_header_only"
        ),
        "attribute_section_count": attribute_sections,
        "attributes": attributes,
        "attribute_conflicts": conflicts,
        "attribute_parse_errors": sorted(set(parse_errors)),
        "profile": profile_name,
    }






def _apply_external_isa_state_evidence(
    candidates: dict[tuple[int, int], _Symbol],
    proofs: dict[tuple[int, int], _IsaStateProof],
) -> None:
    """Attach state only to independently recovered exact entry boundaries."""

    if not proofs:
        return
    for candidate in candidates.values():
        section_offset = candidate.section_offset
        if section_offset is not None:
            proof = proofs.get((candidate.section_index, section_offset))
            if proof is not None:
                expected_thumb = proof.mode == "thumb"
                candidate.isa_state_proofs = tuple(
                    sorted(
                        {*candidate.isa_state_proofs, proof},
                        key=lambda item: (item.method, item.sort_key),
                    )
                )
                if candidate.thumb is None:
                    candidate.thumb = expected_thumb
                elif candidate.thumb != expected_thumb:
                    candidate.state_conflicts = tuple(
                        sorted(
                            {
                                *candidate.state_conflicts,
                                "mproj_guest_pc_isa_state" if proof.method == "hash_bound_mproj_guest_pc_v1" else proof.method,
                            }
                        )
                    )

        updated_entries: list[_EntryPoint] = []
        for entry in candidate.alternate_entries:
            entry_offset = (
                section_offset + entry.address - candidate.address
                if section_offset is not None
                else None
            )
            proof = (
                proofs.get((candidate.section_index, entry_offset))
                if entry_offset is not None
                else None
            )
            if proof is None:
                updated_entries.append(entry)
                continue
            expected_thumb = proof.mode == "thumb"
            if entry.thumb is not None and entry.thumb != expected_thumb:
                candidate.state_conflicts = tuple(
                    sorted(
                        {
                            *candidate.state_conflicts,
                            f"{'mproj_guest_pc_isa_state' if proof.method == 'hash_bound_mproj_guest_pc_v1' else proof.method}:{entry.name}",
                        }
                    )
                )
            updated_entries.append(
                replace(
                    entry,
                    thumb=expected_thumb if entry.thumb is None else entry.thumb,
                    isa_state_proofs=tuple(
                        sorted(
                            {*entry.isa_state_proofs, proof},
                            key=lambda item: (item.method, item.sort_key),
                        )
                    ),
                )
            )
        candidate.alternate_entries = tuple(updated_entries)


def _apply_runtime_layout_evidence(
    candidates: dict[tuple[int, int], _Symbol],
    proofs: dict[tuple[int, int], Any],
) -> None:
    """Attach non-serialized object mapping spans to their exact candidates."""

    for candidate in candidates.values():
        if candidate.section_offset is None:
            continue
        proof = proofs.get((candidate.section_index, candidate.section_offset))
        if (
            proof is None
            or int(proof.size) != int(candidate.size or proof.size)
            or not proof.layout_regions
        ):
            continue
        candidate.runtime_layout = proof.layout_regions


def _initial_candidates(
    *,
    elf: Any,
    symbols: list[_Symbol],
    zero_sized: list[_Symbol],
    entry_seeds: list[_Seed],
    mappings: dict[int, list[_Mapping]],
) -> tuple[
    dict[tuple[int, int], _Symbol],
    list[tuple[str | None, str, dict[str, Any] | None]],
]:
    candidates = {
        (item.section_index, item.address): item
        for item in symbols
    }
    issues: list[tuple[str | None, str, dict[str, Any] | None]] = []
    sized_ranges = [
        (
            item.section_index,
            item.address,
            item.address + item.size,
            item.name,
        )
        for item in symbols
    ]
    containing = _index_containing_sized_ranges(sized_ranges, [
        (item.section_index, item.address) for item in [*zero_sized, *entry_seeds]
    ])

    for item in zero_sized:
        conflict = containing.get((item.section_index, item.address))
        if conflict and item.address != conflict[0]:
            owner = candidates[(item.section_index, conflict[0])]
            _merge_entry_point(
                owner,
                _EntryPoint(
                    address=item.address,
                    thumb=item.thumb,
                    name=item.name,
                    exported=item.exported,
                    seed_sources=("zero_sized_symbol",),
                    kind="symbol_alias_entry",
                ),
                issues,
            )
            continue
        item.identity_source = "symbol"
        item.boundary_source = "next_entry_point"
        item.seed_sources = ("zero_sized_symbol",)
        _merge_candidate(candidates, item, issues)

    for seed in entry_seeds:
        conflict = containing.get((seed.section_index, seed.address))
        if conflict and seed.address != conflict[0]:
            section = elf.get_section(seed.section_index)
            offset = seed.address - int(section["sh_addr"])
            owner = candidates[(seed.section_index, conflict[0])]
            _merge_entry_point(
                owner,
                _EntryPoint(
                    address=seed.address,
                    thumb=seed.thumb,
                    name=_hidden_name(section.name, offset),
                    exported=False,
                    seed_sources=(seed.source,),
                    kind="relocated_multi_entry",
                ),
                issues,
            )
            continue
        key = (seed.section_index, seed.address)
        current = candidates.get(key)
        if current:
            if (
                current.thumb is not None
                and seed.thumb is not None
                and current.thumb != seed.thumb
            ):
                current.state_conflicts = tuple(
                    sorted(
                        {
                            *current.state_conflicts,
                            f"seed:{seed.source}",
                        }
                    )
                )
                issues.append(
                    (
                        current.name,
                        "function entry has conflicting ARM/Thumb state",
                        _candidate_entry_evidence(current),
                    )
                )
                continue
            if current.thumb is None:
                current.thumb = seed.thumb
            current.seed_sources = tuple(
                sorted(set(current.seed_sources) | {seed.source})
            )
            current.unwind = seed.unwind
            continue
        section = elf.get_section(seed.section_index)
        offset = seed.address - int(section["sh_addr"])
        candidate = _Symbol(
            name=_hidden_name(section.name, offset),
            section_index=seed.section_index,
            address=seed.address,
            size=0,
            thumb=seed.thumb,
            exported=False,
            identity_source="hidden",
            boundary_source="next_entry_point",
            seed_sources=(seed.source,),
            unwind=seed.unwind,
            section_offset=offset,
        )
        _merge_candidate(candidates, candidate, issues)

    for candidate in candidates.values():
        mapping_kind = _mapping_kind_at(
            mappings.get(candidate.section_index, []), candidate.address
        )
        if mapping_kind in {"a", "t"}:
            mapping_thumb = mapping_kind == "t"
            if candidate.thumb is not None and candidate.thumb != mapping_thumb:
                candidate.state_conflicts = tuple(
                    sorted({*candidate.state_conflicts, "mapping_symbol"})
                )
                issues.append(
                    (
                        candidate.name,
                        "symbol state conflicts with an ARM mapping symbol",
                        _candidate_entry_evidence(candidate),
                    )
                )
            else:
                candidate.thumb = mapping_thumb
        mapped_entries: list[_EntryPoint] = []
        for entry in candidate.alternate_entries:
            entry_mapping = _mapping_kind_at(
                mappings.get(candidate.section_index, []), entry.address
            )
            if entry_mapping not in {"a", "t"}:
                mapped_entries.append(entry)
                continue
            entry_thumb = entry_mapping == "t"
            if entry.thumb is not None and entry.thumb != entry_thumb:
                candidate.state_conflicts = tuple(
                    sorted(
                        {
                            *candidate.state_conflicts,
                            f"alternate_entry_mapping:{entry.name}",
                        }
                    )
                )
                mapped_entries.append(entry)
            else:
                mapped_entries.append(replace(entry, thumb=entry_thumb))
        candidate.alternate_entries = tuple(mapped_entries)
    from .extract_elf import sized_interior_entry_index
    interior_index = sized_interior_entry_index(symbols, candidates.values())
    for key, points in interior_index.items():
        candidates[key].interior_entries = points
    return candidates, issues


def _index_containing_sized_ranges(ranges, queries):
    """Resolve a query worklist, preserving first-observation overlap policy."""
    by_section = defaultdict(list)
    for ordinal, (section, start, end, name) in enumerate(ranges):
        by_section[section].append((start, ordinal, end, name))
    points = defaultdict(set)
    for section, address in queries:
        points[section].add(address)
    result = {}
    for section, addresses in points.items():
        ordered = sorted(by_section.get(section, ()))
        active = []
        cursor = 0
        for address in sorted(addresses):
            while cursor < len(ordered) and ordered[cursor][0] <= address:
                start, ordinal, end, name = ordered[cursor]
                heapq.heappush(active, (ordinal, end, start, name))
                cursor += 1
            while active and active[0][1] <= address:
                heapq.heappop(active)
            if active:
                _, _, start, name = active[0]
                result[section, address] = start, name
    return result


def _containing_sized_range(
    ranges: list[tuple[int, int, int, str]],
    section_index: int,
    address: int,
) -> tuple[int, str] | None:
    for candidate_section, start, end, name in ranges:
        if candidate_section == section_index and start <= address < end:
            return start, name
    return None


def _merge_candidate(
    candidates: dict[tuple[int, int], _Symbol],
    candidate: _Symbol,
    issues: list[tuple[str | None, str, dict[str, Any] | None]],
) -> None:
    key = (candidate.section_index, candidate.address)
    current = candidates.get(key)
    if current is None:
        candidates[key] = candidate
        return
    if (
        current.thumb is not None
        and candidate.thumb is not None
        and current.thumb != candidate.thumb
    ):
        current.state_conflicts = tuple(
            sorted(
                {
                    *current.state_conflicts,
                    *(f"candidate:{source}" for source in candidate.seed_sources),
                }
            )
        )
        issues.append(
            (
                current.name,
                "function entry has conflicting ARM/Thumb state",
                _candidate_entry_evidence(current),
            )
        )
        return
    if current.thumb is None:
        current.thumb = candidate.thumb
    current.seed_sources = tuple(
        sorted(set(current.seed_sources) | set(candidate.seed_sources))
    )
    current.unwind = current.unwind or candidate.unwind
    current.isa_state_proofs = tuple(
        sorted(
            set(current.isa_state_proofs) | set(candidate.isa_state_proofs),
            key=lambda item: (item.method, item.sort_key),
        )
    )


def _merge_entry_point(
    owner: _Symbol,
    entry: _EntryPoint,
    issues: list[tuple[str | None, str, dict[str, Any] | None]],
) -> None:
    """Attach a proved interior entry without inventing another byte owner."""

    by_address = {item.address: item for item in owner.alternate_entries}
    current = by_address.get(entry.address)
    if current is None:
        owner.alternate_entries = tuple(
            sorted(
                (*owner.alternate_entries, entry),
                key=lambda item: (item.address, item.name),
            )
        )
        return
    if (
        current.thumb is not None
        and entry.thumb is not None
        and current.thumb != entry.thumb
    ):
        owner.state_conflicts = tuple(
            sorted(
                {
                    *owner.state_conflicts,
                    f"alternate_entry:{current.name}",
                    f"alternate_entry:{entry.name}",
                }
            )
        )
        issues.append(
            (
                owner.name,
                "multi-entry group has conflicting ARM/Thumb state",
                _candidate_entry_evidence(owner),
            )
        )
        return
    merged = _EntryPoint(
        address=current.address,
        thumb=current.thumb if current.thumb is not None else entry.thumb,
        name=min(current.name, entry.name),
        exported=current.exported or entry.exported,
        seed_sources=tuple(
            sorted(set(current.seed_sources) | set(entry.seed_sources))
        ),
        kind=(
            current.kind if current.kind == entry.kind else "multi_source_entry"
        ),
        isa_state_proofs=tuple(
            sorted(
                set(current.isa_state_proofs) | set(entry.isa_state_proofs),
                key=lambda item: (item.method, item.sort_key),
            )
        ),
    )
    owner.alternate_entries = tuple(
        sorted(
            (
                merged if item.address == entry.address else item
                for item in owner.alternate_entries
            ),
            key=lambda item: (item.address, item.name),
        )
    )


def _assign_candidate_ranges(
    elf: Any,
    candidates: dict[tuple[int, int], _Symbol],
) -> list[_Symbol]:
    by_section: dict[int, list[_Symbol]] = {}
    for candidate in candidates.values():
        by_section.setdefault(candidate.section_index, []).append(candidate)
    result: list[_Symbol] = []
    for section_index, items in by_section.items():
        items.sort(key=lambda item: (item.address, item.name))
        section = elf.get_section(section_index)
        section_end = int(section["sh_addr"]) + int(section["sh_size"])
        for ordinal, item in enumerate(items):
            if item.size:
                result.append(item)
                continue
            end = (
                items[ordinal + 1].address
                if ordinal + 1 < len(items)
                else section_end
            )
            if end <= item.address:
                continue
            result.append(
                _Symbol(
                    name=item.name,
                    section_index=item.section_index,
                    address=item.address,
                    size=end - item.address,
                    thumb=item.thumb,
                    exported=item.exported,
                    identity_source=item.identity_source,
                    boundary_source="next_entry_point",
                    seed_sources=item.seed_sources,
                    unwind=item.unwind,
                    state_conflicts=item.state_conflicts,
                    section_offset=item.section_offset,
                    alternate_entries=item.alternate_entries,
                    isa_state_proofs=item.isa_state_proofs,
                    runtime_layout=_runtime_layout_for_bounded_size(
                        item.runtime_layout,
                        end - item.address,
                    ),
                    interior_entries=item.interior_entries,
                )
            )
    return sorted(
        result, key=lambda item: (item.section_index, item.address, item.name)
    )


def _recover_a32_branch_stub_states(
    *,
    elf: Any,
    candidates: dict[tuple[int, int], _Symbol],
    ranged: list[_Symbol],
) -> int:
    """Back-propagate ARM state through an exact one-word branch thunk.

    This is intentionally limited to an EHABI-bounded entry, or an exact
    one-word entry exposed at a validated runtime-object boundary, whose first
    instruction is A32 ``B`` (AL, no link).  That instruction exits the entry
    without changing ISA state, so a branch to an independently known ARM
    entry establishes the thunk's state.  Calls, conditional branches, and
    Thumb targets do not satisfy the contract.  Bytes after an EHABI boundary
    may belong to separately addressable aliases and are not used by this
    proof; a runtime-derived boundary must bound exactly one word.
    """

    recovered = 0
    for item in ranged:
        runtime_boundary_state = (
            "runtime_object_boundary_control_target" in item.seed_sources
        )
        if (
            item.thumb is True
            or (item.thumb is False and not runtime_boundary_state)
            or item.size < 4
            or not (
                "arm_exidx" in item.seed_sources
                or (
                    runtime_boundary_state
                    and item.size == 4
                )
            )
            or item.address % 4
        ):
            continue
        section = elf.get_section(item.section_index)
        offset = item.address-int(section["sh_addr"])
        raw = section.data()[offset:offset+4]
        if len(raw) != 4:
            continue
        word = int.from_bytes(raw, "little")
        if word & 0xFF000000 != 0xEA000000:
            continue
        displacement = (word & 0xFFFFFF) << 2
        if displacement & 0x2000000:
            displacement -= 0x4000000
        target = item.address+8+displacement
        if target == item.address:
            continue
        target_entry = candidates.get((item.section_index, target))
        if (
            target_entry is None
            or target_entry.thumb is not False
            or target_entry.state_conflicts
        ):
            continue
        source = "a32_state_preserving_branch_stub"
        item.thumb = False
        item.seed_sources = tuple(sorted({*item.seed_sources, source}))
        original = candidates[(item.section_index, item.address)]
        original.thumb = False
        original.seed_sources = tuple(sorted({*original.seed_sources, source}))
        recovered += 1
    return recovered


def _sign_extend(value: int, bits: int) -> int:
    sign = 1 << (bits-1)
    return value-(1 << bits) if value & sign else value


def _a32_immediate_control_target(
    raw: bytes, address: int
) -> tuple[int, bool] | None:
    if len(raw) != 4:
        return None
    word = int.from_bytes(raw, "little")
    condition = word >> 28
    if condition != 0xF and (word >> 25) & 7 == 5:
        displacement = _sign_extend((word & 0xFFFFFF) << 2, 26)
        return address+8+displacement, False
    if word & 0xFE000000 == 0xFA000000:
        displacement = _sign_extend(
            ((word & 0xFFFFFF) << 2) | ((word >> 23) & 2),
            26,
        )
        return address+8+displacement, True
    return None


def _thumb_immediate_control_target(
    raw: bytes, address: int
) -> tuple[int, bool] | None:
    if len(raw) != 4:
        return None
    first = int.from_bytes(raw[:2], "little")
    second = int.from_bytes(raw[2:], "little")
    if first & 0xF800 != 0xF000:
        return None
    sign = (first >> 10) & 1
    j1, j2 = (second >> 13) & 1, (second >> 11) & 1
    i1, i2 = 1 ^ (j1 ^ sign), 1 ^ (j2 ^ sign)
    high = (
        (sign << 24)
        | (i1 << 23)
        | (i2 << 22)
        | ((first & 0x3FF) << 12)
    )
    if second & 0xD000 == 0xD000:
        displacement = _sign_extend(high | ((second & 0x7FF) << 1), 25)
        return address+4+displacement, True
    if second & 0xD001 == 0xC000:
        displacement = _sign_extend(high | ((second & 0x7FE) << 1), 25)
        return (address+4 & ~3)+displacement, False
    return None


def _known_control_states(
    *,
    candidates: dict[tuple[int, int], _Symbol],
    mappings: dict[int, list[_Mapping]],
    executable_sections: list[tuple[int, int, int, str]],
    known_control_names: dict[int, str],
) -> dict[int, bool]:
    """Index independently established code-entry states once per rule pass."""

    known_states = {
        item.address: item.thumb
        for item in candidates.values()
        if item.thumb is not None and not item.state_conflicts
    }
    for address in known_control_names:
        containing = _section_containing(executable_sections, address)
        if containing is None:
            continue
        kind = _mapping_kind_at(mappings.get(containing[0], []), address)
        if kind in {"a", "t"}:
            known_states[address] = kind == "t"
        elif "plt" in containing[3].lower():
            known_states[address] = False
    return known_states


def _reachable_control_consensus_hits(
    body: bytes, address: int, thumb: bool, known_states: dict[int, bool]
) -> set[int] | None:
    """Count raw control equations only at reachable instruction boundaries.

    Decoding constrains where an equation can occur; it never supplies its
    destination state. In particular, the halves of A32 indirect loads can
    resemble T32 BLX instructions after an earlier Thumb exit. Those bytes
    cannot establish the entry state. None means unsupported flow and blocks
    choosing either ISA; it must never be treated as an absence of evidence
    for the competing interpretation.
    """
    target_equation = (
        _thumb_immediate_control_target if thumb else _a32_immediate_control_target
    )
    possible = {
        offset for offset in range(0, len(body) - 3, 2 if thumb else 4)
        if (target := target_equation(body[offset:offset + 4], address + offset))
        is not None and known_states.get(target[0]) == target[1]
    }
    if not possible:
        return set()
    cs, arm, _ = _load_dependencies()
    decoder = cs.Cs(cs.CS_ARCH_ARM, cs.CS_MODE_THUMB if thumb else cs.CS_MODE_ARM)
    decoder.detail = True
    pending, visited, occupied, hits = [0], set(), {}, set()
    while pending:
        offset = heapq.heappop(pending)
        if offset in visited or not 0 <= offset < len(body):
            continue
        visited.add(offset)
        ins = next(decoder.disasm(body[offset:offset + 4], address + offset, count=1), None)
        if ins is None:
            return None
        if ins.id == arm.ARM_INS_IT:
            return None
        for byte in range(offset, offset + ins.size):
            if byte in occupied and occupied[byte] != offset:
                return None
            occupied[byte] = offset
        call, jump = ins.group(cs.CS_GRP_CALL), ins.group(cs.CS_GRP_JUMP)
        if ins.size == 4 and offset in possible and (call or jump):
            hits.add(offset)
        conditional = ins.cc not in (arm.ARM_CC_AL, arm.ARM_CC_INVALID)
        conditional |= ins.id in (arm.ARM_INS_CBZ, arm.ARM_INS_CBNZ)
        if ins.group(cs.CS_GRP_INT) or ins.id == arm.ARM_INS_UDF:
            # Exception return behavior is outside this state proof.
            return None
        if call:
            target = target_equation(bytes(ins.bytes), ins.address)
            if target is not None and target[1] == thumb:
                heapq.heappush(pending, target[0] - address)
        if jump and not call:
            # Only same-state direct branches can establish a local successor.
            if ins.operands and ins.operands[-1].type == arm.ARM_OP_IMM and ins.id != arm.ARM_INS_BLX:
                heapq.heappush(pending, ins.operands[-1].imm - address)
            elif not _is_return_instruction(ins, arm):
                return None
            if not conditional:
                continue
        try:
            _, writes = ins.regs_access()
        except Exception:
            return None
        if arm.ARM_REG_PC in writes and not call and not jump:
            if not _is_return_instruction(ins, arm):
                return None
            if not conditional:
                continue
        heapq.heappush(pending, offset + ins.size)
    return hits


def _recover_pc_relative_control_consensus_states(
    *,
    elf: Any,
    candidates: dict[tuple[int, int], _Symbol],
    ranged: list[_Symbol],
    mappings: dict[int, list[_Mapping]],
    executable_sections: list[tuple[int, int, int, str]],
    known_control_names: dict[int, str],
) -> int:
    """Infer state only when repeated raw control equations agree on known code.

    Two distinct reachable branch/call sites must resolve to independently state-known
    entries (or ABI-defined PLT entries) in one ISA, while the competing ISA
    interpretation resolves none.  Ordinary decode success is not evidence.
    """

    known_states = _known_control_states(
        candidates=candidates,
        mappings=mappings,
        executable_sections=executable_sections,
        known_control_names=known_control_names,
    )
    recovered = 0
    for item in ranged:
        if (
            item.thumb is not None
            or "arm_exidx" not in item.seed_sources
            or item.size < 8
        ):
            continue
        section = elf.get_section(item.section_index)
        offset = item.address-int(section["sh_addr"])
        body = section.data()[offset:offset+item.size]
        arm_hits = _reachable_control_consensus_hits(body, item.address, False, known_states)
        thumb_hits = _reachable_control_consensus_hits(body, item.address, True, known_states)
        if arm_hits is None or thumb_hits is None:
            continue
        mode = (
            False if len(arm_hits) >= 2 and not thumb_hits
            else True if len(thumb_hits) >= 2 and not arm_hits
            else None
        )
        if mode is None:
            continue
        source = "pc_relative_control_target_consensus"
        item.thumb = mode
        item.seed_sources = tuple(sorted({*item.seed_sources, source}))
        original = candidates[(item.section_index, item.address)]
        original.thumb = mode
        original.seed_sources = tuple(sorted({*original.seed_sources, source}))
        known_states[item.address] = mode
        recovered += 1
    return recovered


def _recover_unexplained_tail_entry(
    *,
    elf: Any,
    symbol: _Symbol,
    decoded: _DecodedFunction,
    known_states: dict[int, bool],
    capstone: Any,
    arm_const: Any,
    compact_unwind_words: dict[tuple[int, int], int] | None = None,
) -> _DiscoveredTarget | None:
    """Prove one coalesced tail entry without using decode success as state.

    Linker-merged EHABI ranges can contain a second function after the primary
    entry's terminal exit.  The boundary is admitted only at the first
    unexplained byte after that exit, and ISA state still requires the same
    repeated raw control-target consensus used for ordinary unknown entries.
    """

    if (
        symbol.identity_source != "hidden"
        or symbol.boundary_source != "next_entry_point"
        or "arm_exidx" not in symbol.seed_sources
        or decoded.error is None
        or "unexplained range" not in decoded.error
    ):
        return None
    regions = decoded.evidence.get("regions", [])
    tail = next(
        (
            item
            for index, item in enumerate(regions)
            if item.get("kind") == "unexplained"
            and not any(
                later.get("kind") == "code"
                for later in regions[index + 1 :]
            )
        ),
        None,
    )
    if tail is None:
        return None
    relative = int(tail["offset"])
    if relative <= 0 or relative >= symbol.size:
        return None
    preceding = [
        entry
        for entry in decoded.entries
        if entry.kind == "instruction"
        and entry.instruction is not None
        and entry.address < symbol.address + relative
    ]
    if not preceding:
        return None
    last = max(preceding, key=lambda item: item.address)
    instruction = last.instruction
    if instruction is None:
        return None
    exit_summary = decoded.evidence.get("control_exit_summary", {})
    noreturn_offsets = {
        int(item)
        for item in exit_summary.get("noreturn_instruction_offsets", [])
    }
    terminal = bool(
        _extract_decode._is_return_instruction(instruction, arm_const)
        or (
            instruction.group(capstone.CS_GRP_JUMP)
            and not instruction.group(capstone.CS_GRP_CALL)
            and not _extract_decode._instruction_is_conditional(
                instruction, arm_const
            )
        )
        or last.address - symbol.address in noreturn_offsets
    )
    if not terminal:
        return None

    section = elf.get_section(symbol.section_index)
    section_start = int(section["sh_addr"])
    section_offset = symbol.address - section_start + relative
    body = section.data()[section_offset : symbol.address - section_start + symbol.size]
    address = symbol.address + relative
    arm_hits = _reachable_control_consensus_hits(body, address, False, known_states)
    thumb_hits = _reachable_control_consensus_hits(body, address, True, known_states)
    if arm_hits is None or thumb_hits is None:
        return None
    runtime_boundary = bool(
        symbol.runtime_layout
        and sum(int(item.size) for item in symbol.runtime_layout) == relative
    )
    required_hits = 1 if runtime_boundary else 2
    strong_consensus = bool(
        address % 4 == 0 and len(arm_hits) >= 2 and not thumb_hits
        or address % 2 == 0 and len(thumb_hits) >= 2 and not arm_hits
    )
    thumb = (
        False
        if address % 4 == 0 and len(arm_hits) >= required_hits and not thumb_hits
        else True
        if address % 2 == 0 and len(thumb_hits) >= required_hits and not arm_hits
        else None
    )
    ehabi_a32_source: str | None = None
    if compact_unwind_words and address % 4 == 0:
        anchors = [
            (anchor, word)
            for (section_index, anchor), word in compact_unwind_words.items()
            if section_index == symbol.section_index and anchor <= address
        ]
        if anchors:
            restored = _ehabi_personality_zero_restored_registers(
                max(anchors)[1]
            )
            if restored and _a32_frame_matches_ehabi(
                    body=body,
                    address=address,
                    restored=restored,
                    known_states=known_states,
                ):
                ehabi_a32_source = "ehabi_a32_frame_correspondence"
            elif restored == frozenset() and _a32_empty_frame_matches_ehabi(
                body=body,
                address=address,
                known_states=known_states,
            ):
                ehabi_a32_source = "ehabi_a32_leaf_correspondence"
    if ehabi_a32_source:
        if thumb is True:
            return None
        thumb = False
    if thumb is None:
        return None
    if "pc_relative_control_target_consensus" in symbol.seed_sources:
        owner_offset = symbol.address - section_start
        prefix = section.data()[owner_offset : owner_offset + relative]
        owner_arm_hits = _reachable_control_consensus_hits(prefix, symbol.address, False, known_states)
        owner_thumb_hits = _reachable_control_consensus_hits(prefix, symbol.address, True, known_states)
        if owner_arm_hits is None or owner_thumb_hits is None:
            return None
        owner_state_survives = bool(
            symbol.thumb is False
            and len(owner_arm_hits) >= 2
            and not owner_thumb_hits
            or symbol.thumb is True
            and len(owner_thumb_hits) >= 2
            and not owner_arm_hits
        )
        if not owner_state_survives:
            return None
    return _DiscoveredTarget(
        section_index=symbol.section_index,
        address=address,
        thumb=thumb,
        source=(
            "pc_relative_control_target_consensus"
            if strong_consensus
            else (
                ehabi_a32_source
                if ehabi_a32_source
                else "runtime_object_boundary_control_target"
            )
        ),
    )


def _linked_compact_unwind_words(
    elf: Any,
    executable_sections: list[tuple[int, int, int, str]],
) -> dict[tuple[int, int], int]:
    """Index unrelocated compact EHABI words in a linked image.

    Relocatable objects need relocation replay and deliberately do not enter
    this path.  Conflicting duplicate entries are omitted rather than chosen.
    """

    if elf.header["e_type"] not in {"ET_EXEC", "ET_DYN"}:
        return {}
    result: dict[tuple[int, int], int] = {}
    conflicts: set[tuple[int, int]] = set()
    seen: dict[tuple[int, int], int] = {}
    for section in elf.iter_sections():
        if section.name != ".ARM.exidx":
            continue
        linked_index = int(section["sh_link"])
        if not any(item[0] == linked_index for item in executable_sections):
            continue
        raw = section.data()
        base = int(section["sh_addr"])
        for offset in range(0, len(raw)-7, 8):
            first = int.from_bytes(raw[offset:offset+4], "little")
            unwind = int.from_bytes(raw[offset+4:offset+8], "little")
            address = (base+offset+_signed_prel31(first)) & 0xFFFFFFFE
            containing = _section_containing(executable_sections, address)
            if containing is None or containing[0] != linked_index:
                continue
            key = (linked_index, address)
            if key in seen and seen[key] != unwind:
                conflicts.add(key)
            seen[key] = unwind
            if not unwind & 0x80000000:
                continue
            previous = result.get(key)
            if previous is not None and previous != unwind:
                conflicts.add(key)
            else:
                result[key] = unwind
    for key in conflicts:
        result.pop(key, None)
    return result


def _ehabi_personality_zero_restored_registers(
    word: int,
) -> frozenset[int] | None:
    """Decode the bounded core-register subset of EHABI personality zero."""

    if word >> 24 != 0x80:
        return None
    operations = [(word >> shift) & 0xFF for shift in (16, 8, 0)]
    restored: set[int] = set()
    cursor = 0
    while cursor < len(operations):
        operation = operations[cursor]
        if operation == 0xB0:  # finish; remaining bytes must be finish padding
            if any(item != 0xB0 for item in operations[cursor:]):
                return None
            break
        if 0xA0 <= operation <= 0xAF:
            registers = set(range(4, 5+(operation & 7)))
            if operation & 8:
                registers.add(14)
            cursor += 1
        elif operation == 0xB1 and cursor+1 < len(operations):
            mask = operations[cursor+1]
            if not mask or mask & 0xF0:
                return None
            registers = {register for register in range(4) if mask & (1 << register)}
            cursor += 2
        else:
            return None
        if restored & registers:
            return None
        restored.update(registers)
    return frozenset(restored)


def _ehabi_personality_zero_core_registers(
    word: int,
) -> frozenset[int] | None:
    """Return the personality-zero restore set only when it restores LR."""

    restored = _ehabi_personality_zero_restored_registers(word)
    return restored if restored is not None and 14 in restored else None


def _recover_ehabi_thumb_frame_states(
    *,
    elf: Any,
    candidates: dict[tuple[int, int], _Symbol],
    ranged: list[_Symbol],
    compact_unwind_words: dict[tuple[int, int], int],
) -> int:
    """Prove Thumb state from an exact frame/EHABI correspondence.

    A Thumb-1 PUSH at the entry and a corresponding POP-to-PC must agree
    exactly with the independently encoded EHABI restoration set.  Decode
    success is neither consulted nor accepted as evidence.
    """

    recovered = 0
    for item in ranged:
        if (
            item.thumb is not None
            or item.state_conflicts
            or item.size < 4
            or item.size % 2
            or "arm_exidx" not in item.seed_sources
            or not item.unwind
            or item.unwind.get("kind") != "compact"
        ):
            continue
        unwind_word = compact_unwind_words.get(
            (item.section_index, item.address)
        )
        if unwind_word is None:
            continue
        restored = _ehabi_personality_zero_core_registers(unwind_word)
        if restored is None:
            continue
        section = elf.get_section(item.section_index)
        offset = item.address-int(section["sh_addr"])
        body = section.data()[offset:offset+item.size]
        if len(body) != item.size:
            continue
        push = int.from_bytes(body[:2], "little")
        if push & 0xFE00 != 0xB400 or not push & 0x0100:
            continue
        saved = {
            register for register in range(8) if push & (1 << register)
        }
        saved.add(14)
        if frozenset(saved) != restored:
            continue
        expected_pop = 0xBD00 | (push & 0xFF)
        if not any(
            int.from_bytes(body[relative:relative+2], "little") == expected_pop
            for relative in range(2, len(body)-1, 2)
        ):
            continue
        source = "ehabi_thumb_frame_correspondence"
        item.thumb = True
        item.seed_sources = tuple(sorted({*item.seed_sources, source}))
        original = candidates[(item.section_index, item.address)]
        original.thumb = True
        original.seed_sources = tuple(sorted({*original.seed_sources, source}))
        recovered += 1
    return recovered


def _recover_ehabi_a32_frame_states(
    *,
    elf: Any,
    candidates: dict[tuple[int, int], _Symbol],
    ranged: list[_Symbol],
    compact_unwind_words: dict[tuple[int, int], int],
) -> int:
    """Prove A32 state from exact raw frame and compact-EHABI masks.

    A runtime-boundary tail remains inside the preceding EHABI interval.  A
    non-empty personality-zero restore set must agree exactly with an A32
    stack save and restore.  An empty set admits only a linear, SP-preserving
    leaf ending in BX LR or a state-preserving branch to known ARM code.
    Ordinary decode success is deliberately insufficient.
    """

    anchors_by_section: dict[int, list[tuple[int, int]]] = defaultdict(list)
    for (section_index, address), word in compact_unwind_words.items():
        anchors_by_section[section_index].append((address, word))
    for anchors in anchors_by_section.values():
        anchors.sort()

    recovered = 0
    for item in ranged:
        runtime_boundary_state = (
            "runtime_object_boundary_control_target" in item.seed_sources
        )
        if (
            item.thumb is True
            or (item.thumb is False and not runtime_boundary_state)
            or item.state_conflicts
            or item.size < 8
            or item.size % 4
            or item.address % 4
            or not (
                "arm_exidx" in item.seed_sources
                or runtime_boundary_state
            )
        ):
            continue
        anchors = anchors_by_section.get(item.section_index, ())
        covering = [entry for entry in anchors if entry[0] <= item.address]
        if not covering:
            continue
        anchor_address, unwind_word = covering[-1]
        if (
            "arm_exidx" in item.seed_sources
            and anchor_address != item.address
        ):
            continue
        restored = _ehabi_personality_zero_restored_registers(unwind_word)
        if restored is None:
            continue
        section = elf.get_section(item.section_index)
        offset = item.address-int(section["sh_addr"])
        body = section.data()[offset:offset+item.size]
        if len(body) != item.size:
            continue
        known_states = {
            candidate.address: candidate.thumb
            for candidate in candidates.values()
            if candidate.thumb is not None and not candidate.state_conflicts
        }
        source = (
            "ehabi_a32_frame_correspondence"
            if restored and _a32_frame_matches_ehabi(
                body=body,
                address=item.address,
                restored=restored,
                known_states=known_states,
            )
            else "ehabi_a32_leaf_correspondence"
            if restored == frozenset() and _a32_empty_frame_matches_ehabi(
                body=body,
                address=item.address,
                known_states=known_states,
            )
            else None
        )
        if source is None:
            continue
        item.thumb = False
        item.seed_sources = tuple(sorted({*item.seed_sources, source}))
        original = candidates[(item.section_index, item.address)]
        original.thumb = False
        original.seed_sources = tuple(sorted({*original.seed_sources, source}))
        recovered += 1
    return recovered


def _recover_ehabi_a32_stack_frame_states(
    *,
    elf: Any,
    candidates: dict[tuple[int, int], _Symbol],
    ranged: list[_Symbol],
    compact_unwind_words: dict[tuple[int, int], int],
    compact_unwind_programs: dict | None = None,
    address_relocations: dict[int, _RelocationEvidence] | None = None,
    known_control_names: dict[int, str] | None = None,
) -> int:
    """Recover exact EHABI entries with allocated or masked core frames."""
    from .extract_frames import compact_core_frame, a32_stack_frame_matches
    from .extract_unwind_frames import compact_unwind_layout, a32_unwind_layout_matches

    known_states = {
        candidate.address: candidate.thumb
        for candidate in candidates.values()
        if candidate.thumb is not None and not candidate.state_conflicts
    }
    recovered = 0
    for item in ranged:
        if (item.thumb is not None or item.state_conflicts
                or "arm_exidx" not in item.seed_sources):
            continue
        word = compact_unwind_words.get((item.section_index, item.address))
        frame = None if word is None else compact_core_frame(word)
        operations = (compact_unwind_programs or {}).get((item.section_index, item.address))
        layout = None if operations is None else compact_unwind_layout(operations)
        if item.alternate_entries or (item.unwind or {}).get('landing_pads'):
            layout = None
        if frame is None and layout is None:
            continue
        section = elf.get_section(item.section_index)
        offset = item.address - int(section["sh_addr"])
        if offset < 0 or offset + item.size > int(section["sh_size"]):
            continue
        body = section.data()[offset:offset + item.size]
        matcher, description = (a32_stack_frame_matches, frame) if frame is not None else (a32_unwind_layout_matches, layout)
        if not matcher(body, item.address, description, known_states):
            from .extract_control_facts import a32_control_facts
            facts = a32_control_facts(body, item.address, address_relocations or {},
                names=known_control_names, roots=[*(e.address for e in item.alternate_entries),
                    *(item.unwind or {}).get('landing_pads', ())])
            if facts is None or not matcher(body, item.address, description, known_states, facts):
                continue
        source = "ehabi_a32_stack_frame_correspondence"
        for symbol in (item, candidates[(item.section_index, item.address)]):
            symbol.thumb = False
            symbol.seed_sources = tuple(sorted({*symbol.seed_sources, source}))
        known_states[item.address] = False
        recovered += 1
    return recovered


def _a32_linear_frame_prefix(word: int) -> bool:
    """Accept a non-control A32 instruction that cannot redefine SP or PC."""

    if word >> 28 == 0xF:
        return False
    if (word >> 25) & 7 in {4, 5}:
        return False
    if word & 0x0FFFFFF0 in {0x012FFF10, 0x012FFF30}:
        return False
    instruction_class = (word >> 26) & 3
    if instruction_class not in {0, 1}:
        return False
    destination = (word >> 12) & 0xF
    if destination in {13, 15}:
        return False
    if instruction_class == 1:
        base = (word >> 16) & 0xF
        writeback = not bool(word & (1 << 24)) or bool(word & (1 << 21))
        if base == 13 and writeback:
            return False
    return True


def _a32_frame_matches_ehabi(
    *,
    body: bytes,
    address: int,
    restored: frozenset[int],
    known_states: dict[int, bool],
) -> bool:
    """Match a non-empty EHABI restore set to exact A32 frame encodings."""

    if not restored or len(body) < 8 or len(body) % 4:
        return False
    words = [
        int.from_bytes(body[relative:relative+4], "little")
        for relative in range(0, len(body), 4)
    ]
    register_mask = sum(1 << register for register in restored)
    save_words = {0xE92D0000 | register_mask}
    if len(restored) == 1:
        register = next(iter(restored))
        save_words.add(0xE52D0004 | (register << 12))
    save_indices = [
        index for index, word in enumerate(words) if word in save_words
    ]
    if not save_indices:
        return False
    first_save = save_indices[0]
    if not all(_a32_linear_frame_prefix(word) for word in words[:first_save]):
        return False

    if 14 in restored:
        return_mask = (register_mask & ~(1 << 14)) | (1 << 15)
        restore_words = {0xE8BD0000 | return_mask}
        leaf_return_required = False
    else:
        restore_words = {0xE8BD0000 | register_mask}
        if len(restored) == 1:
            register = next(iter(restored))
            restore_words.add(0xE49D0004 | (register << 12))
        leaf_return_required = True
    restore_indices = [
        index for index, word in enumerate(words) if word in restore_words
    ]
    if not any(index > first_save for index in restore_indices):
        return False
    if not leaf_return_required:
        return True

    last_restore = restore_indices[-1]
    if any(word == 0xE12FFF1E for word in words[last_restore+1:]):
        return True
    for index in range(last_restore+1, len(words)):
        word = words[index]
        if word & 0xFF000000 != 0xEA000000:
            continue
        target = _a32_immediate_control_target(
            body[index*4:index*4+4], address+index*4
        )
        if target is not None and known_states.get(target[0]) is False:
            return True
    return False


def _a32_empty_frame_matches_ehabi(
    *,
    body: bytes,
    address: int,
    known_states: dict[int, bool],
) -> bool:
    """Match one exact SP-preserving A32 leaf in an empty EHABI interval."""

    if len(body) < 4 or len(body) % 4:
        return False
    words = [
        int.from_bytes(body[relative:relative+4], "little")
        for relative in range(0, len(body), 4)
    ]
    for index, word in enumerate(words):
        if word == 0xE12FFF1E:
            return True
        if word & 0xFF000000 == 0xEA000000:
            target = _a32_immediate_control_target(
                body[index*4:index*4+4], address+index*4
            )
            return bool(
                target is not None and known_states.get(target[0]) is False
            )
        if not _a32_linear_frame_prefix(word):
            return False
    return False


def _allocated_nonexecutable_ranges(elf: Any) -> list[tuple[int, int]]:
    return sorted(
        (
            int(section["sh_addr"]),
            int(section["sh_addr"])+int(section["sh_size"]),
        )
        for section in elf.iter_sections()
        if int(section["sh_flags"]) & 0x2
        and not int(section["sh_flags"]) & 0x4
        and int(section["sh_size"])
    )


def _a32_literal_load(
    word: int, address: int
) -> tuple[int, int] | None:
    """Return (destination register, literal address) for A32 LDR literal."""

    if word & 0xFF7F0000 != 0xE51F0000:
        return None
    destination = (word >> 12) & 0xF
    if destination == 15:
        return None
    displacement = word & 0xFFF
    literal = address+8+displacement if word & 0x00800000 else address+8-displacement
    return destination, literal


def _a32_add_pc_literal_value(word: int, register: int) -> bool:
    return word in {
        0xE08F0000 | (register << 12) | register,
        0xE080000F | (register << 16) | (register << 12),
    }


def _recover_a32_pc_relative_literal_tail_states(
    *,
    elf: Any,
    candidates: dict[tuple[int, int], _Symbol],
    ranged: list[_Symbol],
    mappings: dict[int, list[_Mapping]],
    executable_sections: list[tuple[int, int, int, str]],
    known_control_names: dict[int, str],
    allocated_data_ranges: list[tuple[int, int]],
) -> int:
    """Prove A32 state for literal-materializing direct-tail stubs.

    Every word after the tail branch must be a literal consumed by an A32
    PC-relative load/add chain, each resulting address must be allocated
    non-executable data, and the terminal state-preserving branch must reach
    independently known ARM code.  These are two separate architectural
    equations; a merely successful A32 decode is not used.
    """

    known_states = _known_control_states(
        candidates=candidates,
        mappings=mappings,
        executable_sections=executable_sections,
        known_control_names=known_control_names,
    )
    recovered = 0
    for item in ranged:
        if (
            item.thumb is not None
            or item.state_conflicts
            or item.address % 4
            or item.size < 16
            or item.size % 4
            or "arm_exidx" not in item.seed_sources
        ):
            continue
        section = elf.get_section(item.section_index)
        offset = item.address-int(section["sh_addr"])
        body = section.data()[offset:offset+item.size]
        if len(body) != item.size:
            continue
        words = [
            int.from_bytes(body[relative:relative+4], "little")
            for relative in range(0, len(body), 4)
        ]
        proved = False
        for branch_index, branch_word in enumerate(words[:-1]):
            branch_relative = branch_index*4
            if branch_word & 0xFF000000 != 0xEA000000:
                continue
            control = _a32_immediate_control_target(
                body[branch_relative:branch_relative+4],
                item.address+branch_relative,
            )
            if control is None or control[1] or known_states.get(control[0]) is not False:
                continue
            trailing = set(range(branch_relative+4, len(body), 4))
            if not trailing:
                continue
            materialized: set[int] = set()
            for load_index, load_word in enumerate(words[:branch_index]):
                load_relative = load_index*4
                load = _a32_literal_load(
                    load_word, item.address+load_relative
                )
                if load is None:
                    continue
                register, literal_address = load
                literal_relative = literal_address-item.address
                if literal_relative not in trailing:
                    continue
                literal_value = int.from_bytes(
                    body[literal_relative:literal_relative+4], "little"
                )
                for add_index in range(load_index+1, branch_index):
                    if not _a32_add_pc_literal_value(
                        words[add_index], register
                    ):
                        continue
                    data_target = (
                        item.address+add_index*4+8+literal_value
                    ) & 0xFFFFFFFF
                    if any(
                        start <= data_target < end
                        for start, end in allocated_data_ranges
                    ):
                        materialized.add(literal_relative)
                        break
            if materialized != trailing:
                continue
            thumb_control_hit = any(
                (
                    target := _thumb_immediate_control_target(
                        body[relative:relative+4], item.address+relative
                    )
                ) is not None
                and known_states.get(target[0]) == target[1]
                for relative in range(0, branch_relative, 2)
            )
            if not thumb_control_hit:
                proved = True
                break
        if not proved:
            continue
        source = "a32_pc_relative_literal_tail_stub"
        item.thumb = False
        item.seed_sources = tuple(sorted({*item.seed_sources, source}))
        original = candidates[(item.section_index, item.address)]
        original.thumb = False
        original.seed_sources = tuple(sorted({*original.seed_sources, source}))
        known_states[item.address] = False
        recovered += 1
    return recovered


def _executable_sections(elf: Any) -> list[tuple[int, int, int, str]]:
    result: list[tuple[int, int, int, str]] = []
    for index, section in enumerate(elf.iter_sections()):
        flags = int(section["sh_flags"])
        if not flags & 0x4 or not int(section["sh_size"]):
            continue
        start = int(section["sh_addr"])
        result.append((index, start, start + int(section["sh_size"]), section.name))
    return result


def _merge_discovered_targets(
    *,
    elf: Any,
    candidates: dict[tuple[int, int], _Symbol],
    targets: set[_DiscoveredTarget],
) -> tuple[bool, list[tuple[str | None, str]]]:
    added = False
    issues: list[tuple[str | None, str]] = []
    sized_ranges = [
        (
            item.section_index,
            item.address,
            item.address + item.size,
            item.name,
        )
        for item in candidates.values()
        if item.boundary_source == "sized_symbol" and item.size
    ]
    sized_by_start = {
        (item.section_index, item.address): item
        for item in candidates.values()
        if item.boundary_source == "sized_symbol" and item.size
    }
    containing = _index_containing_sized_ranges(sized_ranges, [
        (item.section_index, item.address) for item in targets
    ])
    for target in sorted(
        targets, key=lambda item: (item.section_index, item.address, item.source)
    ):
        if target.target_kind == "existing_entry_state":
            current = candidates.get((target.section_index, target.address))
            if current is None:
                # A direct edge proves reachability/state inside an existing
                # sized owner, without inventing a callable function boundary.
                conflict = containing.get((target.section_index, target.address))
                if conflict and target.address != conflict[0]:
                    owner = sized_by_start[(target.section_index, conflict[0])]
                    section = elf.get_section(target.section_index)
                    before = owner.alternate_entries
                    merge_issues = []
                    _merge_entry_point(owner, _EntryPoint(address=target.address,
                        thumb=target.thumb,
                        name=_hidden_name(section.name, target.address-int(section["sh_addr"])),
                        exported=False, seed_sources=(target.source,),
                        kind="direct_control_entry"), merge_issues)
                    added |= owner.alternate_entries != before
                    issues.extend((name, reason) for name, reason, _ in merge_issues)
                continue
            if current.thumb is not None and current.thumb != target.thumb:
                current.state_conflicts = tuple(sorted({*current.state_conflicts, "incoming_edge:direct_branch_state"}))
                issues.append((current.name, "direct branch conflicts with entry-point ISA state"))
            else:
                if current.thumb is None:
                    current.thumb = target.thumb
                    added = True
                    current.seed_sources = tuple(sorted({*current.seed_sources, target.source}))
            continue
        conflict = containing.get((target.section_index, target.address))
        if conflict:
            if target.address != conflict[0]:
                section = elf.get_section(target.section_index)
                offset = target.address - int(section["sh_addr"])
                merge_issues: list[
                    tuple[str | None, str, dict[str, Any] | None]
                ] = []
                owner = sized_by_start[(target.section_index, conflict[0])]
                before = owner.alternate_entries
                _merge_entry_point(
                    owner,
                    _EntryPoint(
                        address=target.address,
                        thumb=target.thumb,
                        name=_hidden_name(section.name, offset),
                        exported=False,
                        seed_sources=(target.source,),
                        kind=(
                            "legacy_direct_call_entry"
                            if target.target_kind == "legacy_call_candidate"
                            else (
                                "direct_tail_entry"
                                if target.target_kind == "tail_function_entry"
                                else "direct_edge_multi_entry"
                            )
                        ),
                    ),
                    merge_issues,
                )
                if owner.alternate_entries != before:
                    added = True
                issues.extend((name, reason) for name, reason, _ in merge_issues)
            continue
        key = (target.section_index, target.address)
        current = candidates.get(key)
        if current:
            if current.thumb is not None and current.thumb != target.thumb:
                current.state_conflicts = tuple(
                    sorted(
                        {
                            *current.state_conflicts,
                            f"incoming_edge:{target.source}",
                        }
                    )
                )
                issues.append(
                    (current.name, "direct call conflicts with entry-point ISA state")
                )
            else:
                sources = tuple(
                    sorted(set(current.seed_sources) | {target.source})
                )
                if current.thumb is None:
                    current.thumb = target.thumb
                    added = True
                current.seed_sources = sources
            continue
        section = elf.get_section(target.section_index)
        offset = target.address - int(section["sh_addr"])
        candidates[key] = _Symbol(
            name=_hidden_name(section.name, offset),
            section_index=target.section_index,
            address=target.address,
            size=0,
            thumb=target.thumb,
            exported=False,
            identity_source="hidden",
            boundary_source="next_entry_point",
            seed_sources=(target.source,),
            section_offset=offset,
        )
        added = True
    return added, issues




def _function_identity(
    symbol: str,
    section_index: int,
    section_offset: int,
    duplicate_symbol_names: set[str],
) -> str:
    if symbol not in duplicate_symbol_names:
        return symbol
    return f"{symbol}#section_{section_index}_{section_offset:x}"




def _collect_address_relocations(
    elf: Any, relocation_type: Any, symbol_table_type: Any
) -> dict[int, _RelocationEvidence]:
    """Collect address-space relocations without discarding symbol-less RELATIVE.

    The older instruction map intentionally contains only named relocations in
    one target section.  PIC/GOT proof also needs dynamic relocations whose
    ``sh_info`` is zero and R_ARM_RELATIVE entries whose target is carried by
    the in-place addend, so retain those facts in a separate exact catalog.
    """

    sections = list(elf.iter_sections())
    allocated = [
        (
            index,
            int(section["sh_addr"]),
            int(section["sh_addr"]) + int(section["sh_size"]),
            section,
        )
        for index, section in enumerate(sections)
        if int(section["sh_flags"]) & 0x2 and int(section["sh_size"])
    ]
    result: dict[int, _RelocationEvidence] = {}
    for relocation_section in sections:
        if not isinstance(relocation_section, relocation_type):
            continue
        linked_symbols = elf.get_section(int(relocation_section["sh_link"]))
        target_index = int(relocation_section["sh_info"])
        fixed_target = (
            elf.get_section(target_index)
            if 0 < target_index < len(sections)
            else None
        )
        for relocation in relocation_section.iter_relocations():
            raw_offset = int(relocation["r_offset"])
            if elf.header["e_type"] == "ET_REL":
                if fixed_target is None:
                    continue
                address = int(fixed_target["sh_addr"]) + raw_offset
                target = (
                    target_index,
                    int(fixed_target["sh_addr"]),
                    fixed_target,
                )
            else:
                address = raw_offset
                containing = next(
                    (item for item in allocated if item[1] <= address < item[2]),
                    None,
                )
                if containing is None:
                    continue
                target = (containing[0], containing[1], containing[3])

            symbol: str | None = None
            symbol_value: int | None = None
            symbol_type: str | None = None
            symbol_index = int(relocation["r_info_sym"])
            if symbol_index and isinstance(linked_symbols, symbol_table_type):
                linked_symbol = linked_symbols.get_symbol(symbol_index)
                candidate = linked_symbol.name
                symbol = candidate or None
                raw_value = int(linked_symbol["st_value"])
                symbol_section = linked_symbol["st_shndx"]
                symbol_value = raw_value
                if elf.header["e_type"] == "ET_REL" and isinstance(
                    symbol_section, int
                ):
                    symbol_value += int(
                        elf.get_section(symbol_section)["sh_addr"]
                    )
                symbol_type = str(linked_symbol["st_info"]["type"])

            addend: int | None
            if relocation.is_RELA():
                addend = int(relocation["r_addend"])
            else:
                section_offset = address - target[1]
                target_data = target[2].data()
                addend = (
                    int.from_bytes(
                        target_data[section_offset : section_offset + 4],
                        "little",
                        signed=False,
                    )
                    if 0 <= section_offset <= len(target_data) - 4
                    else None
                )

            type_number = int(relocation["r_info_type"])
            result[address] = _RelocationEvidence(
                address=address,
                type_number=type_number,
                type_name=_ARM_RELOCATION_NAMES.get(
                    type_number, f"R_ARM_{type_number}"
                ),
                symbol=symbol,
                symbol_value=symbol_value,
                symbol_type=symbol_type,
                addend=addend,
                target_section_index=target[0],
                target_section=target[2].name,
                target_section_offset=address - target[1],
            )
    return result


def _collect_relocated_code_pointer_seeds(
    elf: Any,
    relocations: dict[int, _RelocationEvidence],
) -> list[_Seed]:
    """Recover exact internal code entries named by relocated pointer slots."""

    executable = _executable_sections(elf)
    seeds: set[tuple[int, int, bool, str]] = set()
    for relocation in relocations.values():
        if relocation.target_section.startswith(".rel"):
            continue
        raw_target: int | None = None
        if relocation.type_name == "R_ARM_RELATIVE":
            raw_target = relocation.addend
        elif relocation.type_name in {"R_ARM_ABS32", "R_ARM_TARGET1"}:
            if relocation.symbol_value is not None and relocation.symbol_type in {
                "STT_FUNC",
                "STT_NOTYPE",
            }:
                raw_target = relocation.symbol_value + (relocation.addend or 0)
        elif relocation.type_name in {"R_ARM_GLOB_DAT", "R_ARM_JUMP_SLOT"}:
            if relocation.symbol_value and relocation.symbol_type == "STT_FUNC":
                raw_target = relocation.symbol_value
        if raw_target is None or raw_target == 0:
            continue
        address = raw_target & ~1
        containing = _section_containing(executable, address)
        if containing is None or "plt" in containing[3].lower():
            continue
        if relocation.target_section in {
            ".preinit_array",
            ".init_array",
            ".fini_array",
        }:
            source = f"initializer_relocation:{relocation.target_section}"
        else:
            source = f"relocated_code_pointer:{relocation.target_section}"
        seeds.add((containing[0], address, bool(raw_target & 1), source))
    return [
        _Seed(
            section_index=section_index,
            address=address,
            thumb=thumb,
            source=source,
        )
        for section_index, address, thumb, source in sorted(seeds)
    ]


def _collect_plt_symbols(
    elf: Any, relocation_type: Any, symbol_table_type: Any
) -> dict[int, str]:
    """Map ARM PLT entry addresses to their dynamic relocation symbols."""

    names: list[str] = []
    for section in elf.iter_sections():
        if not isinstance(section, relocation_type) or "plt" not in section.name:
            continue
        symbol_table = elf.get_section(int(section["sh_link"]))
        if not isinstance(symbol_table, symbol_table_type):
            continue
        for relocation in section.iter_relocations():
            symbol_index = int(relocation["r_info_sym"])
            if symbol_index:
                name = symbol_table.get_symbol(symbol_index).name
                if name:
                    names.append(name)
    if not names:
        return {}
    plt = elf.get_section_by_name(".plt.sec") or elf.get_section_by_name(".plt")
    if plt is None:
        return {}
    layout = _proven_plt_layout(plt.name, int(plt["sh_size"]), len(names))
    if layout is None:
        return {}
    header_size, entry_size = layout
    start = int(plt["sh_addr"]) + header_size
    return {
        start + ordinal * entry_size: name
        for ordinal, name in enumerate(names)
    }


def _proven_plt_layout(
    section_name: str, section_size: int, entry_count: int
) -> tuple[int, int] | None:
    if entry_count <= 0:
        return None
    if section_name == ".plt.sec":
        return (0, 16) if section_size == entry_count * 16 else None
    candidates = [
        (32, 16),  # LLVM lld ARM PLT
        (20, 12),  # GNU ld ARM PLT
    ]
    matches = [
        (header, entry)
        for header, entry in candidates
        if section_size == header + entry_count * entry
    ]
    return matches[0] if len(matches) == 1 else None


def _inferred_zero_sized_symbol_extent(symbol: _Symbol) -> bool:
    return (
        symbol.identity_source == "symbol"
        and symbol.boundary_source == "next_entry_point"
        and "zero_sized_symbol" in symbol.seed_sources
    )


def _admit_reachable_with_deferred_unreachable(
    *,
    symbol: _Symbol,
    decoded: _DecodedFunction,
    mappings: list[_Mapping],
) -> _DecodedFunction:
    """Emit exact reachable code while quarantining entry-less cold bytes.

    Recursive descent has already proved which instructions are reachable from
    every admitted entry.  An otherwise successful decode may therefore keep
    a packet when its only failure is one or more unclaimed byte ranges, but
    only when no mapping symbol or independently proved alternate entry names
    any byte in those ranges.  The ranges remain explicit ownership blockers;
    this is partial-translation admission, not whole-module closure.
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
    if not scoped_candidate:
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
    tables.extend(_extract_decode.recover_owned_a32_branch_veneer_tables(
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
        decoded = _extract_decode._decode_reachable(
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

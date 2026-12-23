"""Strict ARM ELF extraction and canonicalization."""

from __future__ import annotations

import heapq
import time
from collections import Counter, defaultdict
from contextlib import closing
from dataclasses import dataclass, replace
from pathlib import Path
from typing import Any, Callable, Iterator

from .errors import InputError
from .extract_code_pointers import recover_code_pointer_states
from .extract_control_facts import a32_control_facts
from .extract_decode import _decode_reachable
from .extract_elf import (
    _allocated_nonexecutable_ranges, _arm_architecture_contract, _collect_address_relocations,
    _collect_exidx_seeds, _collect_relocated_code_pointer_seeds, _collect_relocations,
    _collect_symbols, _executable_sections, _hidden_name, _load_dependencies, _mapping_kind_at,
    _section_containing, _signed_prel31, collect_plt_symbols, sized_interior_entry_index,
)
from .extract_execution import DecodeExecutor, compact_decode
from .extract_frames import a32_stack_frame_matches, compact_core_frame
from .extract_function import (
    _admit_aligned_a32_residual_lookup, _admit_reachable_with_deferred_unreachable,
    _attach_landing_pads, _extract_function,
)
from .extract_instructions import (
    _a32_immediate_control_target, _instruction_is_conditional, _is_return_instruction,
    _thumb_immediate_control_target,
)
from .extract_isa import _candidate_entry_evidence, _validate_external_isa_state_evidence
from .extract_mono_aot import exception_handlers
from .extract_models import (
    _DecodeRejected, _DecodedFunction, _DiscoveredTarget, _EntryPoint, _IsaStateProof, _Mapping,
    _RelocationEvidence, _Seed, _Symbol,
)
from .extract_recovery import DirectCallRecoveryIndex
from .extract_render import _deduplicate_rejections, _rejection
from .extract_runtime import validate_runtime_matches
from .extract_unwind_frames import (
    a32_unwind_layout_matches, compact_unwind_layout, linked_compact_unwind_programs,
)
from .io import sha256_file


_DISCOVERY_ROUNDS = 32
# Below this many decodes a round costs less in-process than in the worker pool.
_PARALLEL_WORKLIST = 128
_BOUNDARY_FALLTHROUGH = "reachable control flow falls through the function boundary"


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

    if workers < 1:
        raise ValueError("decode workers must be positive")
    capstone, arm_const, elf_types = _load_dependencies()

    if not path.is_file():
        raise InputError(f"input ELF does not exist: {path}")

    module_hash = sha256_file(path)
    with path.open("rb") as handle:
        elf = elf_types[0](handle)
        if elf.elfclass != 32 or elf.header["e_machine"] != "EM_ARM":
            raise InputError(f"{path} is not a 32-bit ARM ELF")
        if not elf.little_endian:
            raise InputError("big-endian ARM ELF files are not supported in the MVP")
        scan = _ModuleScan(
            path=path,
            elf=elf,
            elf_types=elf_types,
            capstone=capstone,
            arm_const=arm_const,
            module_hash=module_hash,
            isa_state_evidence=isa_state_evidence,
            packet_sink=packet_sink,
            progress=progress,
            workers=workers,
        )
        scan.collect_candidates(runtime_reference)
        scan.discover()
        scan.render()
    return scan.functions, _deduplicate_rejections(scan.rejected)


@dataclass
class _RoundWork:
    """What one discovery round has to decode, and how far it has got."""

    number: int
    ranged: list[_Symbol]
    worklist: list[_Symbol]
    parallel: bool
    started: float
    total_bytes: int
    decoded_bytes: int = 0

    def progress_at(self, fraction: float) -> float:
        """Each round is expected to cover a tenth of what the last one left."""

        return 50.0 * (1.0 - 0.1 ** (self.number - 1 + fraction))

    def eta(self) -> float | None:
        if not self.decoded_bytes:
            return None
        return ((time.monotonic() - self.started) *
                (self.total_bytes - self.decoded_bytes) / self.decoded_bytes)


class _ModuleScan:
    """The evidence and running results of one module's extraction.

    The three steps run in order: ``collect_candidates`` names the entries the
    file itself proves, ``discover`` decodes to a fixed point of entries, states
    and no-return facts, and ``render`` turns the settled ranges into packets.
    """

    def __init__(
        self,
        *,
        path: Path,
        elf: Any,
        elf_types: tuple[Any, Any, Any],
        capstone: Any,
        arm_const: Any,
        module_hash: str,
        isa_state_evidence: dict[str, Any] | None,
        packet_sink: Callable[[dict[str, Any]], None] | None,
        progress: Callable[[str, dict[str, Any]], None] | None,
        workers: int,
    ) -> None:
        _, SymbolTableSection, RelocationSection = elf_types
        self.path = path
        self.elf = elf
        self.capstone = capstone
        self.arm_const = arm_const
        self.packet_sink = packet_sink
        self.progress = progress
        self.workers = workers
        self.module_id = f"{path.name}:{module_hash[:12]}"
        self.functions: list[dict[str, Any]] = []
        self.rejected: list[dict[str, Any]] = []

        self.architecture = _arm_architecture_contract(elf)
        self.external_isa_states = _validate_external_isa_state_evidence(
            elf=elf,
            module_hash=module_hash,
            evidence=isa_state_evidence,
        )
        self.runtime_states: dict[tuple[int, int], Any] = {}
        self.symbols, self.zero_sized, self.mappings, self.address_names = _collect_symbols(
            elf, SymbolTableSection
        )
        self.relocations = _collect_relocations(
            elf, RelocationSection, SymbolTableSection
        )
        self.address_relocations = _collect_address_relocations(
            elf, RelocationSection, SymbolTableSection
        )
        self.known_control_names = dict(self.address_names)
        self.known_control_names.update(
            collect_plt_symbols(elf, RelocationSection, SymbolTableSection)
        )
        self.exidx_seeds, exidx_issues = _collect_exidx_seeds(
            elf, RelocationSection, SymbolTableSection, self.mappings
        )
        self.pointer_seeds = _collect_relocated_code_pointer_seeds(
            elf, self.address_relocations, self.mappings
        )
        for issue in exidx_issues:
            self._reject(None, issue)

        self.candidates: dict[tuple[int, int], _Symbol] = {}
        self.known_noreturn_addresses: set[int] = set()
        self.cache = _DecodeDependencyCache()

    def _report(self, detail: dict[str, Any]) -> None:
        if self.progress is None:
            return
        try:
            self.progress("scan", detail)
        except Exception:
            # Progress transport is explicitly best-effort and must not alter
            # extraction results or turn a healthy local scan into a failure.
            pass

    def _reject(
        self, symbol: str | None, reason: str, entry_evidence: dict[str, Any] | None = None
    ) -> None:
        self.rejected.append(
            _rejection(
                self.module_id,
                symbol,
                "unsupported_decode",
                reason,
                entry_evidence=entry_evidence,
            )
        )

    def _emit(self, packet_document: dict[str, Any]) -> None:
        if self.packet_sink is None:
            self.functions.append(packet_document)
        else:
            self.packet_sink(packet_document)

    def _decode(self, symbol: _Symbol, symbol_by_address: dict[int, str]) -> _DecodedFunction:
        return _decode_reachable(
            elf=self.elf,
            symbol=symbol,
            mappings=self.mappings.get(symbol.section_index, []),
            relocations=self.relocations.get(symbol.section_index, {}),
            address_relocations=self.address_relocations,
            address_names=self.address_names,
            capstone=self.capstone,
            arm_const=self.arm_const,
            executable_sections=self.executable_sections,
            symbol_by_address=symbol_by_address,
            architecture=self.architecture,
            known_noreturn_addresses=self.known_noreturn_addresses,
        )

    # Step 1: entries the file proves without decoding.

    def collect_candidates(self, runtime_reference: tuple[Path, Path] | None) -> None:
        self.candidates, candidate_issues = _initial_candidates(
            elf=self.elf,
            symbols=self.symbols,
            zero_sized=self.zero_sized,
            entry_seeds=[*self.exidx_seeds, *self.pointer_seeds],
            mappings=self.mappings,
        )
        _apply_external_isa_state_evidence(self.candidates, self.external_isa_states)
        _attach_landing_pads(
            self.path, self.candidates, self.exidx_seeds, self.rejected, self.module_id
        )
        _attach_mono_handlers(self.elf, self.candidates, candidate_issues)
        if runtime_reference is not None:
            self._apply_runtime_reference(runtime_reference)
        for symbol, reason, entry_evidence in candidate_issues:
            self._reject(symbol, reason, entry_evidence)

        self._report(
            {
                "phase": "candidate_discovery",
                "items_completed": 0,
                "items_total": _DISCOVERY_ROUNDS,
                "progress": 0.0,
            }
        )

        self.executable_sections = _executable_sections(self.elf)
        self.compact_unwind_words = _linked_compact_unwind_words(
            self.elf, self.executable_sections
        )
        self.compact_unwind_programs = linked_compact_unwind_programs(
            self.elf, self.executable_sections
        )
        self.allocated_data_ranges = _allocated_nonexecutable_ranges(self.elf)

    def _apply_runtime_reference(self, runtime_reference: tuple[Path, Path]) -> None:
        proofs, _runtime_rejections = validate_runtime_matches(self.elf, *runtime_reference)
        _apply_runtime_layout_evidence(self.candidates, proofs)
        # Preserve established packet identities; transfer only missing
        # entry state, after complete relocation replay at this boundary.
        for (section_index, offset), proof in proofs.items():
            address = int(self.elf.get_section(section_index)["sh_addr"]) + offset
            candidate = self.candidates.get((section_index, address))
            if candidate is not None and candidate.thumb is None:
                self.runtime_states[section_index, offset] = proof
        _apply_external_isa_state_evidence(self.candidates, self.runtime_states)

    # Step 2: decode until no round finds an entry or a no-return fact.

    def discover(self) -> None:
        executor = DecodeExecutor(self.path, dict(
            mappings=self.mappings, relocations=self.relocations,
            address_relocations=self.address_relocations, address_names=self.address_names,
            executable_sections=self.executable_sections, symbol_by_address=self.known_control_names,
            architecture=self.architecture), self.workers)
        with closing(executor):
            for number in range(1, _DISCOVERY_ROUNDS + 1):
                if not self._discovery_round(number, executor):
                    return
        self._reject(None, "direct-call discovery did not converge")

    def _discovery_round(self, number: int, executor: DecodeExecutor) -> bool:
        """Decode what changed since the last round; say whether anything new was learned."""

        ranged = _assign_candidate_ranges(self.elf, self.candidates)
        self.cache.prune({_decode_cache_key(symbol) for symbol in ranged})
        self._recover_entry_states(ranged)
        known_states = _known_control_states(
            candidates=self.candidates,
            mappings=self.mappings,
            executable_sections=self.executable_sections,
            known_control_names=self.known_control_names,
        )
        # Only changed exact ranges and dependency-invalidated callers decode.
        # Cached compact facts survive round barriers and final rendering.
        worklist = [symbol for symbol in ranged
                    if self.cache.peek(_decode_cache_key(symbol)) is None]
        work = _RoundWork(
            number=number,
            ranged=ranged,
            worklist=worklist,
            parallel=self.workers > 1 and len(worklist) >= _PARALLEL_WORKLIST,
            started=time.monotonic(),
            total_bytes=sum(max(1, symbol.size) for symbol in worklist),
        )
        discovered: set[_DiscoveredTarget] = set()
        noreturn: set[int] = set()
        step = max(1, len(ranged) // 100)
        for index, (symbol, decoded) in enumerate(self._round_decodes(work, executor), 1):
            discovered.update(decoded.targets)
            tail_target = _recover_unexplained_tail_entry(
                elf=self.elf,
                symbol=symbol,
                decoded=decoded,
                known_states=known_states,
                capstone=self.capstone,
                arm_const=self.arm_const,
                compact_unwind_words=self.compact_unwind_words,
            )
            if tail_target is not None:
                discovered.add(tail_target)
            exits = decoded.evidence.get("control_exit_summary", {})
            if exits.get("proved_noreturn", False):
                noreturn.add(symbol.address)
            noreturn.update(
                symbol.address + int(offset)
                for offset in exits.get("local_noreturn_entry_offsets", [])
            )
            if index % step == 0 or index == len(ranged):
                self._report_round_decode(work, index)
        self._report_round_done(work)
        if self._merge_round(discovered, noreturn):
            return True
        # Last, for the entries that no decoded code reaches directly.
        return bool(recover_code_pointer_states(
            elf=self.elf, candidates=self.candidates, ranged=ranged
        ))

    def _recover_entry_states(self, ranged: list[_Symbol]) -> None:
        """Establish missing ISA states from evidence other than decode success.

        The order matters: a state one pass proves is input to the next.
        """

        module = dict(elf=self.elf, candidates=self.candidates, ranged=ranged)
        code = dict(
            mappings=self.mappings,
            executable_sections=self.executable_sections,
            known_control_names=self.known_control_names,
        )
        _recover_a32_branch_stub_states(**module)
        _recover_pc_relative_control_consensus_states(**module, **code)
        _recover_ehabi_thumb_frame_states(
            **module, compact_unwind_words=self.compact_unwind_words
        )
        _recover_ehabi_a32_frame_states(
            **module, compact_unwind_words=self.compact_unwind_words
        )
        _recover_ehabi_a32_stack_frame_states(
            **module,
            compact_unwind_words=self.compact_unwind_words,
            compact_unwind_programs=self.compact_unwind_programs,
            address_relocations=self.address_relocations,
            known_control_names=self.known_control_names,
        )
        _recover_a32_pc_relative_literal_tail_states(
            **module, **code, allocated_data_ranges=self.allocated_data_ranges
        )
        _recover_arm_only_states(self.candidates, ranged, self.architecture)

    def _round_decodes(
        self, work: _RoundWork, executor: DecodeExecutor
    ) -> Iterator[tuple[_Symbol, _DecodedFunction]]:
        """Yield every range with its decode, in address order."""

        prepared = (iter(executor.decode(work.worklist, self.known_noreturn_addresses))
                    if work.parallel else None)
        for symbol in work.ranged:
            cache_key = _decode_cache_key(symbol)
            decoded = self.cache.get(cache_key)
            if decoded is None:
                if prepared is not None:
                    decoded_symbol, decoded = next(prepared)
                    if _decode_cache_key(decoded_symbol) != cache_key:
                        raise RuntimeError("source decode worker order differs")
                else:
                    decoded = self._decode(symbol, self.known_control_names)
                decoded = compact_decode(decoded)
                work.decoded_bytes += max(1, symbol.size)
                self.cache.put(cache_key, decoded)
            yield symbol, decoded

    def _report_round_decode(self, work: _RoundWork, index: int) -> None:
        self._report(
            {
                "phase": "candidate_discovery_decode",
                "round": work.number,
                "items_completed": index,
                "items_total": len(work.ranged),
                "progress": work.progress_at(index / len(work.ranged)),
                "candidates": len(work.ranged),
                "decode_worklist": len(work.worklist),
                "cpus_active": min(self.workers, len(work.worklist)) if work.parallel else 1,
                "cpus_total": self.workers,
                "eta_scope": "phase",
                "eta": work.eta(),
                "cache_hits": self.cache.round_hits,
                "cache_misses": self.cache.round_misses,
            }
        )

    def _report_round_done(self, work: _RoundWork) -> None:
        self._report(
            {
                "phase": "candidate_discovery",
                "eta_scope": "phase",
                "eta": None,
                "round": work.number,
                "items_completed": work.number,
                "items_total": _DISCOVERY_ROUNDS,
                "progress": work.progress_at(1),
                "candidates": len(work.ranged),
                "cache_hits": self.cache.round_hits,
                "cache_misses": self.cache.round_misses,
                "seconds": round(time.monotonic() - work.started, 3),
                "decode_worklist": len(work.worklist),
                "workers": self.workers if work.parallel else 1,
            }
        )

    def _merge_round(self, discovered: set[_DiscoveredTarget], noreturn: set[int]) -> bool:
        added, issues = _merge_discovered_targets(
            elf=self.elf,
            candidates=self.candidates,
            targets=discovered,
        )
        _apply_external_isa_state_evidence(self.candidates, self.external_isa_states)
        _apply_external_isa_state_evidence(self.candidates, self.runtime_states)
        new_noreturn = noreturn - self.known_noreturn_addresses
        if new_noreturn:
            self.known_noreturn_addresses.update(new_noreturn)
            self.cache.invalidate_targets(new_noreturn)
        if added:
            # Acquiring an exact name can only change this one otherwise
            # complete boundary proof; all other call labels are rebound
            # while the final packet is rendered.
            self.cache.invalidate_errors({_BOUNDARY_FALLTHROUGH})
        for symbol, reason in issues:
            self._reject(symbol, reason)
        return bool(added or new_noreturn)

    # Step 3: packets, then the recoveries that need every packet.

    def render(self) -> None:
        ranged = _assign_candidate_ranges(self.elf, self.candidates)
        if not ranged:
            self._reject(None, "no exact function entry points were found")
            return

        self._report(
            {
                "phase": "function_decode",
                "items_completed": 0,
                "items_total": len(ranged),
                "progress": 50.0,
            }
        )
        # Imported here because both need capstone at import, and a missing
        # capstone must reach the user as the error _load_dependencies raises.
        from .sr_callback_recovery import CallbackRecoveryIndex
        from .sr_dispatch_recovery import DispatchRecoveryIndex
        callbacks = CallbackRecoveryIndex(self.elf, self.module_id)
        dispatches = DispatchRecoveryIndex(self.elf, self.module_id)
        direct_calls = DirectCallRecoveryIndex(self.elf, self.module_id)

        redecodes = self._render_functions(ranged, (callbacks, dispatches, direct_calls))

        self._report({'phase': 'callback_branch_recovery', 'progress': 99.0})
        for packet_document in callbacks.recover(self.rejected):
            dispatches.add_packet(packet_document)
            direct_calls.add_packet(packet_document)
            self._emit(packet_document)

        self._report({'phase': 'direct_dispatch_recovery', 'progress': 99.5})
        for packet_document in dispatches.recover(self.rejected):
            direct_calls.add_packet(packet_document)
            self._emit(packet_document)

        self._report({'phase': 'private_direct_call_recovery', 'progress': 99.8})
        for packet_document in direct_calls.recover(self.rejected):
            self._emit(packet_document)

        self._report(
            {
                "phase": "complete",
                "final_redecodes": redecodes,
                "items_completed": len(ranged),
                "items_total": len(ranged),
                "progress": 100.0,
                "functions": len(self.functions),
                "rejected_decode": len(self.rejected),
            }
        )

    def _render_functions(self, ranged: list[_Symbol], indexes: tuple[Any, ...]) -> int:
        """Emit a packet or a rejection per range; return how many had to be decoded again."""

        symbol_by_address = dict(self.known_control_names)
        symbol_by_address.update({item.address: item.name for item in ranged})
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
        redecodes = 0
        started = time.monotonic()
        step = max(1, len(ranged) // 100)
        for index, symbol in enumerate(ranged, 1):
            mappings = self.mappings.get(symbol.section_index, [])
            decoded = self._settled_decode(symbol)
            if decoded is None:
                redecodes += 1
                decoded = self._decode(symbol, symbol_by_address)
            decoded = _admit_reachable_with_deferred_unreachable(
                symbol=symbol,
                decoded=decoded,
                mappings=mappings,
                settled=True,
            )
            decoded = _admit_aligned_a32_residual_lookup(
                elf=self.elf,
                symbol=symbol,
                decoded=decoded,
                mappings=mappings,
                capstone=self.capstone,
                architecture=self.architecture,
            )
            try:
                packet = _extract_function(
                    elf=self.elf,
                    module_id=self.module_id,
                    symbol=symbol,
                    mappings=mappings,
                    relocations=self.relocations.get(symbol.section_index, {}),
                    address_relocations=self.address_relocations,
                    address_names=self.address_names,
                    symbol_by_address=symbol_by_address,
                    capstone=self.capstone,
                    arm_const=self.arm_const,
                    duplicate_symbol_names=duplicate_symbol_names,
                    decoded=decoded,
                    architecture=self.architecture,
                    known_noreturn_addresses=self.known_noreturn_addresses,
                )
            except _DecodeRejected as error:
                self._reject(symbol.name, str(error), decoded.evidence)
                continue
            packet_document = packet.to_dict()
            for recovery in indexes:
                recovery.add_packet(packet_document)
            self._emit(packet_document)
            if index % step == 0 or index == len(ranged):
                self._report(
                    {
                        "phase": "function_decode",
                        "items_completed": index,
                        "items_total": len(ranged),
                        "progress": 50.0 + (index * 49.0 / len(ranged)),
                        "eta_scope": "phase",
                        "eta": (time.monotonic() - started) * (len(ranged) - index) / index,
                        "cpus_active": 1,
                        "cpus_total": self.workers,
                        "functions": len(self.functions),
                        "rejected_decode": len(self.rejected),
                    }
                )
        return redecodes

    def _settled_decode(self, symbol: _Symbol) -> _DecodedFunction | None:
        """The discovery decode, unless the complete symbol index could change it.

        Candidate names are rebound while rendering the packet. The only decode
        decision that can change merely because a newly discovered entry acquired
        a name is the exact shared-tail fallthrough proof, so only that is retried.
        """

        decoded = self.cache.peek(_decode_cache_key(symbol))
        if decoded is not None and decoded.error == _BOUNDARY_FALLTHROUGH:
            return None
        return decoded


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


def _attach_mono_handlers(
    elf: Any,
    candidates: dict[tuple[int, int], _Symbol],
    issues: list[tuple[str | None, str, dict[str, Any] | None]],
) -> None:
    """Give compiled C# methods the handlers only their exception records name.

    A catch handler is resumed inside the method's activation, like a landing
    pad. The others are called and return, so each is an entry of its own.
    """

    handlers = exception_handlers(elf)
    if not handlers:
        return
    owners = {candidate.address: candidate for candidate in candidates.values()}
    for start, found in handlers.items():
        owner = owners.get(start)
        if owner is None:
            raise InputError(f"SR_MONO_AOT_CLAUSE: no function starts at method 0x{start:x}")
        if found.catches:
            owner.unwind = {**(owner.unwind or {"kind": "mono_aot"}), "landing_pads": list(found.catches)}
        for address in found.callable:
            _merge_entry_point(owner, _EntryPoint(
                address=address, thumb=False, name=f"{owner.name}_handler_{address - start:x}", exported=False,
                seed_sources=("mono_aot_handler",), kind="exception_handler_entry",
            ), issues)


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


def _recover_arm_only_states(
    candidates: dict[tuple[int, int], _Symbol],
    ranged: list[_Symbol],
    architecture: dict[str, Any],
) -> int:
    """Take the state from build attributes that permit A32 and not Thumb.

    The linker merges these from every input object, and an absent Thumb tag
    means that no object was allowed to contain Thumb code.
    """

    attributes = architecture["attributes"]
    if (
        attributes.get("TAG_ARM_ISA_USE") != 1
        or attributes.get("TAG_THUMB_ISA_USE", 0) != 0
        or architecture["attribute_conflicts"]
        or architecture["attribute_parse_errors"]
    ):
        return 0
    source = "arm_only_build_attributes"
    recovered = 0
    for item in ranged:
        if item.thumb is not None or item.state_conflicts or item.address % 4:
            continue
        for entry in (item, candidates[(item.section_index, item.address)]):
            entry.thumb = False
            entry.seed_sources = tuple(sorted({*entry.seed_sources, source}))
        recovered += 1
    return recovered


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
        _is_return_instruction(instruction, arm_const)
        or (
            instruction.group(capstone.CS_GRP_JUMP)
            and not instruction.group(capstone.CS_GRP_CALL)
            and not _instruction_is_conditional(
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

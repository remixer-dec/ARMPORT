"""SR-B2 structural verification and fail-closed S-tier publication."""

from __future__ import annotations

import gc
import re
import multiprocessing
import os
import struct
import shutil
import subprocess
import tempfile
import time
from bisect import bisect_left, bisect_right
from collections import Counter, defaultdict, deque
from collections.abc import Callable, Iterable, Iterator, Mapping, Sequence
from concurrent.futures import ProcessPoolExecutor
from dataclasses import dataclass, replace
from functools import lru_cache
from pathlib import Path
from typing import Any, Final

from elftools.elf.elffile import ELFFile
from elftools.elf.relocation import RelocationSection
from elftools.elf.sections import SymbolTableSection

from .sr_compact_index import read_published_jsonl
from .errors import InputError
from .io import (
    read_json,
    stable_digest,
    write_gzip_jsonl,
    write_json,
    write_jsonl,
)
from .sr_coverage_fn import iter_map_groups
from .sr_contract import get_sr_contract
from .sr_decode import Mem, Reg, UnsupportedEncoding
from .sr_aarch64_literals import local_literal_references, mapping_data_ranges
from .sr_engine_lowering import lowering_contract, valid_lowering_contract
from .sr_fp_status_proof import audit_status_batches, normalize_status_bytes
from .sr_fp_liveness import FP_STATUS_LIVENESS_RULES
from .sr_guest_optimizations import FP_STATUS_CONTRACT, FP_UNOBSERVED_RULE
from .sr_emitter import LONG_BRANCH_GUEST_BYTES
from .sr_transfers import CATCH_POP_LINES, CONTEXT_RETURN, LINKED_JUMP, RESTORE_PROOFS
from .sr_private_frames import (
    local_subroutine_targets,
    noreturn_local_targets,
    require_compatible_private_continuations,
    uses_private_call_frame,
)
from .sr_program import (
    EmitLibrary,
    attach_landing_pads,
    continuation_symbol,
    entry_symbol,
    load_library_functions,
    _Resolver,
)
from .sr_template_core import TemplateContext, TemplateInstance, trap_immediate
from .sr_templates_ctl import ControlUnsupported, bind_control, control_template, decode_instance
from .worker_process import exit_with_parent


SR_STRUCTURAL_SCHEMA_VERSION: Final = 2
_FALLBACK_OWNERSHIP: Final = "fallback_lookup_qualified"
_ENTRY_WORDS: Final = (
    0xD503201F,  # nop patch site
    0xA9BE7BFD,  # stp x29, x30, [sp, #-32]!
    0x910003FD,  # mov x29, sp
    0xB90013AA,  # str w10, [x29, #16]
)
# SR-C4 catch registration after the entry frame: sub sp; ldr; str;
# mov w17, #1; stp; adrp (relocated); add (relocated); str; mov x17, sp; stp;
# str xzr; str.  Relocated immediates are masked.
_CATCH_PUSH_WORDS: Final = (
    (0xD100C3FF, 0xFFFFFFFF),
    (0xF94019F1, 0xFFFFFFFF),
    (0xF90003F1, 0xFFFFFFFF),
    (0x52800031, 0xFFFFFFFF),
    (0x29016FF1, 0xFFFFFFFF),
    (0x90000011, 0x9F00001F),
    (0x91000231, 0xFFC003FF),
    (0xF9000BF1, 0xFFFFFFFF),
    (0x910003F1, 0xFFFFFFFF),
    (0xA901F7F1, 0xFFFFFFFF),
    (0xF90017FF, 0xFFFFFFFF),
    (0xF90019F1, 0xFFFFFFFF),
)
_EH_SECTION: Final = ".data.rel.ro.sr_eh"
_CATCH_EXITS: Final = frozenset({"return", "tail", "tail_import", "dispatch_jump", "dispatch_jump_or_return", "continuation"})
_PRODUCT_PREFIX_TRANSFERS: Final = frozenset(
    {"call", "call_fallthrough_entry", "dispatch_call", "dispatch_jump", "local", "continuation",
     "dispatch_jump_or_return", "local_call", "local_noreturn_call", "local_subroutine_return", "tail",
     "image_call"}
)
_R_AARCH64_JUMP26: Final = 282
_R_AARCH64_CALL26: Final = 283
_R_AARCH64_ADR_PREL_PG_HI21: Final = 275
_R_AARCH64_LDST64_ABS_LO12_NC: Final = 286
_R_AARCH64_LDST128_ABS_LO12_NC: Final = 299
_ALLOWED_EXTERNAL = re.compile(
    r"^(?:sr_f_[0-9a-f]{8}|sr_fc_[0-9a-f]{8}|sr_thunk_[A-Za-z0-9_.$]+|"
    r"sr_dispatch_[A-Za-z0-9_.$]+|sr_resume|sr_svc|sr_setjmp)$"
)


@dataclass(frozen=True, slots=True)
class SrStructuralViolation:
    category: str
    function: str
    label: str

    def to_record(self) -> dict[str, str]:
        return {
            "category": self.category,
            "function": self.function,
            "label": self.label,
        }


class _Violations:
    def __init__(self, limit: int = 100) -> None:
        self.counts: Counter[str] = Counter()
        self.first: list[SrStructuralViolation] = []
        self.limit = limit

    def add(self, category: str, function: str, label: str) -> None:
        self.counts[category] += 1
        if len(self.first) < self.limit:
            self.first.append(SrStructuralViolation(category, function, label))

    @property
    def total(self) -> int:
        return sum(self.counts.values())


@dataclass(frozen=True, slots=True)
class _InstructionMapContract:
    product: str
    expected_mapped_pcs: int | None


def _instruction_map_contract(
    emit_library: Path,
    library: str,
    planned_functions: int,
) -> _InstructionMapContract:
    """Resolve the product-map policy without treating a missing map as stripped.

    Emissions predating the explicit product policy retain their embedded-map
    requirement.  A stripped object is admissible only when a passing emission
    summary declares that every planned object was stripped.
    """

    summary_path = emit_library / "emit-summary.json"
    if not summary_path.is_file():
        return _InstructionMapContract("embedded", None)
    summary = read_json(summary_path)
    instruction_map = summary.get("instruction_map")
    if instruction_map is None:
        return _InstructionMapContract("embedded", None)
    assembly = summary.get("assembly")
    coverage = summary.get("coverage")
    if (
        not isinstance(instruction_map, Mapping)
        or not isinstance(assembly, Mapping)
        or not isinstance(coverage, Mapping)
        or summary.get("decision") != "PASS"
        or summary.get("library") != library
        or type(summary.get("functions")) is not int
        or int(summary["functions"]) != planned_functions
        or type(summary.get("mapped_pcs")) is not int
        or int(summary["mapped_pcs"]) < 0
        or type(assembly.get("assembled")) is not int
        or int(assembly["assembled"]) != planned_functions
        or type(assembly.get("failures")) is not int
        or int(assembly["failures"]) != 0
        or coverage.get("status") != "passed"
    ):
        raise InputError("SR_B2_INPUT: emission instruction-map contract is invalid")
    product = instruction_map.get("product")
    stripped = instruction_map.get("objects_stripped")
    if (
        product not in {"embedded", "stripped"}
        or type(stripped) is not int
        or int(stripped) != (planned_functions if product == "stripped" else 0)
    ):
        raise InputError("SR_B2_INPUT: emission instruction-map contract is invalid")
    return _InstructionMapContract(str(product), int(summary["mapped_pcs"]))


def _verify_structural_function(task, context):
    """Audit one independent function; return evidence without publishing it."""
    (library, emit_library, output_dir, functions_by_id, resolver, map_contract, entries_by_function, product_entries, tail_targets, engine_summary, batching_enabled, f_records, fp_liveness, vfp_alignment, stack_alignment, reentrant_regions) = context[:16]
    # Libraries emitted before the size options declare none of them.
    size_options = context[16] if len(context) > 16 else frozenset()
    image_words = context[17] if len(context) > 17 else None
    vfp_layout = context[18] if len(context) > 18 else 'packed'
    violations = _Violations()
    f_missing_required = f_held_out = f_checked = mapped_pcs = object_count = 0
    function_records = []
    promotable_functions = set()
    batch_counts = Counter()
    single_region_guard = bool(engine_summary and engine_summary.get('contract') == lowering_contract('region-v2'))
    for symbol, records in (task,):
        function_id = str(records[0].get("function", ""))
        function = functions_by_id.get(function_id)
        if function is None:
            violations.add("unknown_function", function_id, symbol)
            continue
        object_count += 1
        mapped_pcs += len(records)
        expected = tuple(pc.rva for pc in function.pcs)
        actual = tuple(int(record["rva"]) for record in records)
        if actual != expected:
            violations.add("pc_map_order", function_id, symbol)
        source_path = emit_library / "functions" / f"{symbol}.s"
        object_path = source_path.with_suffix(".o")
        if not source_path.is_file() or not object_path.is_file():
            violations.add("missing_object", function_id, symbol)
            continue
        source = source_path.read_text(encoding="utf-8")
        for index, record in enumerate(records[:-1]):
            if record.get("transfer") == "setjmp":
                function.catch_pads.setdefault(int(records[index + 1]["rva"]), "setjmp")
        private_targets = (frozenset(local_subroutine_targets(resolver, function))
                           if resolver is not None else frozenset())
        noreturn_calls = (noreturn_local_targets(resolver, function)
                          if resolver is not None else frozenset())
        private_frame = resolver is not None and uses_private_call_frame(resolver, function)
        if resolver is not None:require_compatible_private_continuations(resolver,function)
        image_calls = None
        if any(record.get('transfer') == 'image_call' for record in records):
            image_calls = _image_call_proofs(library, resolver, function, image_words,
                                             entries_by_function.get(function_id, ()))
        return_tails = {}
        if 'shared-return-tails' in size_options:
            from .sr_size_rewrites import shared_return_tail_sizes
            return_tails = shared_return_tail_sizes(
                records, tuple(line.strip() for line in source.splitlines()))
        text, spans = _audit_object(
            object_path, records, entries_by_function.get(function_id, ()),
            violations, function_id, function, library.image_base,
            instruction_map_product=map_contract.product,
            local_subroutines=private_frame, return_tails=return_tails,
        )
        product_bindings = _audit_transfer_rules(
            function, records, source, violations,
            product_entries=product_entries,
            require_product_bindings=True,
            local_subroutines=private_targets,
            private_frame=private_frame,
            tail_targets=tail_targets,
            stack_alignment=stack_alignment,
            size_options=size_options,
            image_calls=image_calls,
            noreturn_calls=noreturn_calls,
        )
        source_pcs = {pc.rva: pc for pc in function.pcs}
        _audit_reentry(records, source, violations, function_id,
                       enabled=reentrant_regions and single_region_guard)
        from .sr_size_rewrites import RULE_OPTIONS
        from .sr_vfp_layout import RULE as VFP_LAYOUT_RULE, SCALAR_LANES
        for record in records:
            # Template bodies are not regenerated here; a recorded size rule
            # still needs its option declared by the library.
            recorded = record.get('engine_lowering', {}).get('rules', ())
            if any(RULE_OPTIONS[rule] not in size_options for rule in recorded if rule in RULE_OPTIONS):
                violations.add('size_rule', function_id, 'undeclared size option')
            if VFP_LAYOUT_RULE in recorded and vfp_layout != SCALAR_LANES:
                violations.add('vfp_layout', function_id, 'rewrite without a declared layout')
        for record in records:
            if record.get('vfp_alignment') is not None and (
                    record['vfp_alignment'] != 'host' or vfp_alignment is None
                    or vfp_alignment.get('policy') != 'host'):
                violations.add('vfp_alignment', function_id, 'undeclared alignment policy')
            if record.get('vfp_alignment') == 'host':
                from .sr_vfp_alignment import literal_vfp_alignment_proved
                source_pc = source_pcs.get(record.get('rva'))
                proved = False
                if source_pc is not None:
                    guest_pc = library.image_base + source_pc.rva
                    try:
                        instruction = decode_instance(TemplateInstance(
                            source_pc.isa, source_pc.encoding, source_pc.it_cond, {}), guest_pc)
                        proved = literal_vfp_alignment_proved(instruction, guest_pc)
                    except UnsupportedEncoding:
                        pass
                if not proved:
                    violations.add('vfp_alignment', function_id, 'unproved instruction-local alignment')
            lazy_rule = record.get('fp_status_liveness')
            if lazy_rule is not None and (fp_liveness is None
                    or fp_liveness.get('decision') != 'PROVED'
                    or lazy_rule not in FP_STATUS_LIVENESS_RULES
                    or (lazy_rule == FP_UNOBSERVED_RULE
                        and fp_liveness.get('contract') != FP_STATUS_CONTRACT)):
                violations.add('fp_status_liveness', function_id, 'undeclared lazy status body')
            lowering = record.get('engine_lowering')
            if lowering is not None and (
                    engine_summary is None
                    or not isinstance(lowering, Mapping)
                    or lowering.get('version') != engine_summary.get('version')
                    or 'retained-status-batch' in lowering.get('rules', ())
                    or 'fp_status_batch' in record
                ):
                violations.add('engine_contract', function_id,
                               'undeclared or nonlocal state in independent PC body')
            region = record.get('engine_region')
            if region is not None:
                from .sr_engine_observation import cold_extent
                try:
                    cold_extent(record)
                    valid_cold = True
                except (InputError, TypeError, KeyError):
                    valid_cold = False
                if (not isinstance(region, Mapping) or engine_summary is None
                        or engine_summary.get('version') != 'region-v2'
                        or not valid_cold
                        or not region.get('entry_rva', -1) <= record['rva'] <= region.get('last_rva', -1)):
                    violations.add('engine_region', function_id, 'invalid cold PC entry')
                elif single_region_guard:
                    guard = region.get('guard_offset')
                    if record['rva'] == region['entry_rva']:
                        if type(guard) is not int or guard != 0:
                            violations.add('engine_region_guard', function_id, 'entry guard required')
                    elif 'guard_offset' in region:
                        violations.add('engine_region_guard', function_id, 'guard on nonentry PC')
                elif 'guard_offset' in region:
                    violations.add('engine_region_guard', function_id, 'legacy contract with new guard')
                if isinstance(region, Mapping) and 'observation_offset' in region:
                    from .sr_engine_observation import observation_records
                    try:
                        observation_records(record)
                        following = source_pcs[region['observation_rva']]
                        if (following.rva != region['last_rva']+4
                                or following.isa != region['observation_isa']
                                or following.size != region['observation_size']
                                or not isinstance(lowering, Mapping)
                                or not {'native-simd-expression', 'atomic-simd-dag', 'adjacent-memory'}.intersection(
                                    lowering.get('rules', ()))):
                            raise ValueError('source observation point differs')
                    except (InputError, ValueError, StopIteration, KeyError, TypeError):
                        violations.add('engine_observation', function_id, 'invalid atomic observation point')
        status_batches, batch_error = audit_status_batches(
            function, records, entries_by_function.get(function_id, ()), f_records,
            library.image_base, enabled=batching_enabled,
        )
        if batch_error:
            violations.add('fp_status_batch', function_id, batch_error)
        if status_batches:
            batch_counts['deferred_commits'] += len(status_batches)
            batch_counts['guarded_runs'] += sum(row['first'] for row in status_batches.values())
            batch_counts['functions'] += 1
        if status_batches or any(
            record.get('engine_lowering') is not None
            or 'engine_reentry' in record
            or record.get('fp_status_liveness') is not None
            or record.get('vfp_alignment') is not None
            or bool(record.get('peephole', {}).get('rewritten'))
            or record.get('transfer') in {'local_call', 'local_subroutine_return',
                                         'dispatch_jump_or_return', 'tail', 'jump_table', 'return'}
            for record in records
        ):
            _audit_binding_object_bytes(source_path, object_path, output_dir, violations, function_id)
        function_byte_complete = f_records is not None
        if f_records is not None:
            for pc, record in zip(function.pcs, records, strict=False):
                qualified = f_records.get(pc.rva)
                engine_lowered = (
                    isinstance(record.get('engine_lowering'), Mapping)
                    and record['engine_lowering'].get('version') in {'instruction-v2', 'region-v2'}
                )
                body_rewritten = (
                    engine_lowered
                    or record.get('fp_status_liveness') is not None
                    or record.get('vfp_alignment') is not None
                    or (
                        isinstance(record.get('peephole'), Mapping)
                        and bool(record['peephole'].get('rewritten'))
                    )
                )
                if qualified is None:
                    function_byte_complete = False
                    if (_missing_f_tier_disposition(record) == "held_out_fallback"
                            or body_rewritten):
                        f_held_out += 1
                    else:
                        f_missing_required += 1
                    continue
                instance = qualified.get("instance", {})
                if (
                    instance.get("isa"), instance.get("encoding"), instance.get("it_cond")
                ) != (pc.isa, pc.encoding.hex(), pc.it_cond):
                    violations.add("f_tier_instance", function_id, f"rva=0x{pc.rva:x}")
                    function_byte_complete = False
                    continue
                start, end = int(record["host_start"]), int(record["host_end"])
                if not _qualified_bytes_match(
                    text[start:end], qualified, record,
                    catch_owner=function.catch_owner,
                    product_binding_verified=pc.rva in product_bindings,
                    fp_status_batch_verified=pc.rva in status_batches,
                ):
                    function_byte_complete = False
                    if body_rewritten:
                        # An optimizer deliberately changes the local body.
                        # Keep its old F-tier bytes as provenance, but hold the
                        # PC out of S-tier until source replay promotes the
                        # owning function.  Unrelated byte mismatches remain
                        # hard structural failures.
                        f_held_out += 1
                    elif _relocated_tail_binding_disposition(
                        text[start:end], qualified, record,
                        product_binding_verified=pc.rva in product_bindings,
                    ):
                        # The old ledger qualified function-entry padding for
                        # a tail PC whose host range moved after folding.  The
                        # verified tail binding remains provenance-only until
                        # source replay requalifies the owner.
                        f_held_out += 1
                    elif _verified_return_rewrite_disposition(
                        record, product_binding_verified=pc.rva in product_bindings,
                    ):
                        # Runtime return checks were rebuilt while retaining a
                        # verified transfer binding; replay owns promotion.
                        f_held_out += 1
                    elif _verified_pc_load_rewrite_disposition(
                        pc, product_binding_verified=pc.rva in product_bindings,
                    ):
                        # Alignment checks changed the value body. Its complete
                        # current control binding was checked above; the old
                        # byte ledger cannot promote it. Source replay must
                        # requalify the owning function.
                        f_held_out += 1
                    else:
                        violations.add("qualified_bytes", function_id, f"rva=0x{pc.rva:x}")
                else:
                    f_checked += 1
        if function_byte_complete:
            promotable_functions.add(function_id)
        function_records.append({
            "schema_version": SR_STRUCTURAL_SCHEMA_VERSION,
            "library": library.name,
            "function_id": function_id,
            "entry": library.image_base + function.entries[0][0],
            "exact_pcs": len(records),
            "object": object_path.name,
            "structural_status": "PASS",
            "byte_identity_status": (
                "PASS" if function_byte_complete else "HELD_OUT_OR_INCOMPLETE"
            ),
        })
    return (violations, object_count, mapped_pcs, f_missing_required, f_held_out,
            f_checked, batch_counts, function_records, promotable_functions)


_structural_worker_context = None


def _initialize_structural_worker(context):
    global _structural_worker_context
    _structural_worker_context = context
    exit_with_parent()


def _structural_worker(task):
    return _verify_structural_function(task, _structural_worker_context)


def _structural_results(groups, context, workers):
    """Bound in-flight records and merge in the original map order.

    Fork inherits immutable indexes once on the supported Linux host. Workers
    modify only their own function's inferred catch pads. Ledgers, counters and
    publication stay in the parent; every worker failure propagates.
    """
    if workers == 1:
        for task in groups:
            yield task, _verify_structural_function(task, context)
        return
    gc.freeze()
    try:
        with ProcessPoolExecutor(max_workers=workers,
                mp_context=multiprocessing.get_context('fork'),
                initializer=_initialize_structural_worker, initargs=(context,)) as pool:
            pending = deque()
            iterator = iter(groups)
            # In-order merge: a deeper window keeps workers busy behind one
            # large function while still bounding records in flight.
            for _ in range(workers * 8):
                task = next(iterator, None)
                if task is None:
                    break
                pending.append((task, pool.submit(_structural_worker, task)))
            while pending:
                task, future = pending.popleft()
                yield task, future.result()
                following = next(iterator, None)
                if following is not None:
                    pending.append((following, pool.submit(_structural_worker, following)))
    finally:
        gc.unfreeze()


def verify_structural_library(
    library: EmitLibrary,
    emit_library: Path,
    output_dir: Path,
    *,
    f_tier: Path | None = None,
    workers: int = 1,
    progress_callback: Callable[[Mapping[str, Any]], object] | None = None,
) -> dict[str, Any]:
    """Verify B1 objects; publish S-tier only with complete SR-A9 bytes."""

    if type(workers) is not int or workers < 1:
        raise InputError("SR_B2_WORKERS: worker count must be positive")
    workers = min(workers, len(os.sched_getaffinity(0)))
    output_dir = output_dir.resolve()
    if output_dir.exists() and any(output_dir.iterdir()):
        raise InputError(f"SR_B2_OUTPUT: output namespace is not empty: {output_dir}")
    required = (
        emit_library / "sr-map.jsonl.gz",
        emit_library / "entries.jsonl",
        emit_library / "functions",
    )
    if any(not path.exists() for path in required):
        raise InputError("SR_B2_INPUT: B1 artifact is incomplete")
    # Measured on DMTest UE3: cache binding 10%, F-tier 5%, packets 25%, objects 60%.
    _structural_progress(progress_callback, "load F-tier", 0, 1, workers=1, span=_F_TIER_SPAN)
    f_records = _load_f_tier(f_tier, library.name) if f_tier is not None else None
    summary_path = emit_library / "emit-summary.json"
    packet_total = (read_json(summary_path).get("functions") if summary_path.is_file() else None)
    packet_total = packet_total if type(packet_total) is int and packet_total > 0 else 0
    functions, plt, shared = load_library_functions(
        library,
        progress=lambda loaded: _structural_progress(
            progress_callback, "load functions", min(loaded, packet_total), packet_total,
            workers=1, span=_PACKETS_SPAN,
        ) if packet_total else None,
    )
    attach_landing_pads(library, functions)
    resolver = _Resolver(library, functions, plt, shared)
    resolver.build()
    declared = (read_json(summary_path).get('guest_optimizations') or {}) if summary_path.is_file() else {}
    resolver.noreturn_local_calls = (isinstance(declared, Mapping)
                                     and 'noreturn-local-calls' in declared.get('enabled', ()))
    for function in functions:
        local_subroutine_targets(resolver, function)
    map_contract = _instruction_map_contract(
        emit_library, library.name, len(functions),
    )
    summary_path = emit_library / 'emit-summary.json'
    fp_liveness = read_json(summary_path).get('fp_status_liveness') if summary_path.is_file() else None
    vfp_alignment = read_json(summary_path).get('vfp_alignment') if summary_path.is_file() else None
    from .sr_vfp_alignment import VFP_ALIGNMENT_CONTRACT
    if vfp_alignment is not None and (not isinstance(vfp_alignment, Mapping)
            or vfp_alignment.get('policy') != 'host' or vfp_alignment.get('qualification') != 'REQUIRED'
            or vfp_alignment.get('contract') != VFP_ALIGNMENT_CONTRACT):
        raise InputError('SR_B2_ALIGNMENT: unsupported alignment policy')
    if fp_liveness is not None:
        from .sr_fp_liveness import library_status_proof
        from .sr_guest_optimizations import FP_STATUS_CONTRACT
        stored_liveness = dict(fp_liveness)
        if stored_liveness.pop('contract', FP_STATUS_CONTRACT) != FP_STATUS_CONTRACT:
            raise InputError('SR_B2_FP_LIVENESS: unsupported reader proof contract')
        expected_liveness = library_status_proof(functions, library.source, library.image_base)
        if stored_liveness != expected_liveness:
            raise InputError('SR_B2_FP_LIVENESS: decoded library reader proof differs')
    from .sr_guest_optimizations import STACK_ALIGNMENT_CONTRACT
    guest_optimizations = read_json(summary_path).get('guest_optimizations') if summary_path.is_file() else None
    stack_alignment = (isinstance(guest_optimizations, Mapping)
                       and 'stack-alignment' in guest_optimizations.get('enabled', ())
                       and guest_optimizations.get('stack_alignment_contract') == STACK_ALIGNMENT_CONTRACT)
    reentrant_regions = (isinstance(guest_optimizations, Mapping)
                         and 'reentrant-regions' in guest_optimizations.get('enabled', ()))
    from .sr_size_rewrites import RULE_OPTIONS
    image_words = (guest_optimizations.get('image_words')
                   if isinstance(guest_optimizations, Mapping) else None)
    size_options = frozenset(
        name for name in (guest_optimizations.get('enabled', ())
                          if isinstance(guest_optimizations, Mapping) else ())
        if name in RULE_OPTIONS.values())
    engine_summary = read_json(summary_path).get('engine_lowering') if summary_path.is_file() else None
    if engine_summary is not None:
        if not valid_lowering_contract(engine_summary.get('version'), engine_summary.get('contract')):
            raise InputError('SR_B2_ENGINE_CONTRACT_REQUIRED: unsupported engine lowering contract')
    batch_summary = (read_json(summary_path).get('fp_status_batching')
                     if summary_path.is_file() else None)
    # A v1 declaration is emitted for every instruction-v2 library so the
    # summary schema stays stable.  It only enables the source-byte proof when
    # the emitter actually retained at least one guarded run.  Treating an
    # all-zero declaration as enabled would force every ordinary function to
    # provide an F-tier ledger even though no status batch exists.
    batching_enabled = (
        isinstance(batch_summary, Mapping)
        and batch_summary.get('version') == 'v1'
        and any(int(batch_summary.get(key, 0) or 0) > 0
                for key in ('deferred_commits', 'guarded_runs', 'functions'))
    )
    if (batch_summary is not None
            and (not isinstance(batch_summary, Mapping)
                 or batch_summary.get('version') != 'v1')):
        raise InputError('SR_B2_INPUT: invalid FP status batching declaration')
    output_dir.mkdir(parents=True, exist_ok=True)
    violations = _Violations()
    functions_by_id = {item.function_id: item for item in functions}
    if len(functions_by_id) != len(functions):
        raise InputError("SR_B2_INPUT: packet function IDs are duplicated")
    entries_by_function: dict[str, list[dict[str, Any]]] = defaultdict(list)
    product_entries: set[str] = set()
    tail_targets = {rva: resolver.pc_isa[rva] for rva in resolver.entries}
    for record in read_published_jsonl(emit_library / "entries.jsonl"):
        function = str(record.get("function", ""))
        if not function:
            raise InputError("SR_B2_INPUT: entry owner is invalid")
        entries_by_function[function].append(record)
        symbol = record.get("symbol")
        if not isinstance(symbol, str):
            raise InputError("SR_B2_INPUT: entry symbol is invalid")
        product_entries.add(symbol)
        if record.get("kind") == "continuation":
            if re.fullmatch(r"sr_fc_[0-9a-f]{8}", symbol) is None:
                raise InputError("SR_B2_INPUT: continuation entry is invalid")

    f_missing_required = 0
    f_held_out = 0
    f_checked = 0
    function_records: list[dict[str, Any]] = []
    promotable_functions: set[str] = set()
    mapped_pcs = 0
    object_count = 0
    batch_counts = Counter()
    exact = _ExactPcLedger(resolver, functions_by_id)
    _structural_progress(progress_callback, "objects", 0, len(functions), workers=workers,
                         span=_OBJECTS_SPAN)
    objects_started = time.monotonic()
    from .sr_vfp_layout import PACKED as VFP_PACKED
    summary_layout = read_json(summary_path).get('vfp_layout') if summary_path.is_file() else None
    vfp_layout = (summary_layout.get('layout', VFP_PACKED)
                  if isinstance(summary_layout, Mapping) else VFP_PACKED)
    context = (library, emit_library, output_dir, functions_by_id, resolver, map_contract, entries_by_function, product_entries, tail_targets, engine_summary, batching_enabled, f_records, fp_liveness, vfp_alignment, stack_alignment, reentrant_regions, size_options, image_words, vfp_layout)
    groups = iter_map_groups(emit_library / "sr-map.jsonl.gz")
    for (symbol, records), result in _structural_results(groups, context, workers):
        function_id = str(records[0].get("function", ""))
        for record in records:
            exact.observe(function_id, record)
        (local_violations, count, pcs, missing, held_out, checked,
         batches, verified_functions, promotable) = result
        violations.counts.update(local_violations.counts)
        remaining = violations.limit - len(violations.first)
        violations.first.extend(local_violations.first[:remaining])
        object_count += count
        mapped_pcs += pcs
        f_missing_required += missing
        f_held_out += held_out
        f_checked += checked
        batch_counts.update(batches)
        function_records.extend(verified_functions)
        promotable_functions.update(promotable)
        if object_count % 128 == 0 or object_count == len(functions):
            _structural_progress(progress_callback, "objects", object_count,
                                 len(functions), workers=workers, span=_OBJECTS_SPAN,
                                 started=objects_started)

    if batching_enabled and any(batch_summary.get(key) != batch_counts[key]
                               for key in ('deferred_commits', 'guarded_runs', 'functions')):
        violations.add('fp_status_batch_summary', library.name, 'source-derived counts differ')
    _audit_shared_tail_owners(library, exact.shared_rva_owners, violations)
    if object_count != len(functions):
        violations.add("function_count", library.name, f"{object_count}/{len(functions)}")
    if (
        map_contract.expected_mapped_pcs is not None
        and mapped_pcs != map_contract.expected_mapped_pcs
    ):
        violations.add(
            "emit_summary", library.name,
            f"mapped_pcs={mapped_pcs}/{map_contract.expected_mapped_pcs}",
        )
    structural_pass = violations.total == 0
    f_ready = f_records is not None and f_missing_required == 0
    decision = "PASS" if structural_pass and f_ready else (
        "BLOCKED_ON_SR_A9" if structural_pass else "FAIL"
    )
    promoted_function_records = [
        item for item in function_records if item["function_id"] in promotable_functions
    ]
    exact_records = exact.exact_records(
        library.name, read_published_jsonl(emit_library / "sr-map.jsonl.gz"), promotable_functions,
    )
    if decision == "PASS":
        ordered = sorted(
            promoted_function_records,
            key=lambda item: (item["entry"], item["function_id"]),
        )
        write_jsonl(output_dir / "sr-s-tier-functions.jsonl", ordered)
        write_gzip_jsonl(output_dir / "sr-s-tier-exact-pcs.jsonl.gz", exact_records)
    else:
        for _ in exact_records:
            pass
    write_jsonl(
        output_dir / "structural-violations.jsonl",
        (item.to_record() for item in violations.first),
    )
    summary = {
        "schema_version": SR_STRUCTURAL_SCHEMA_VERSION,
        "decision": decision,
        "library": library.name,
        "functions": object_count,
        "planned_functions": len(functions),
        "mapped_pcs": mapped_pcs,
        "structural_violations": violations.total,
        "violation_categories": dict(sorted(violations.counts.items())),
        "f_tier": {
            "provided": f_records is not None,
            "checked_pc_copies": f_checked,
            "missing_pc_copies": (
                f_missing_required + f_held_out if f_records is not None else mapped_pcs
            ),
            "missing_required_pc_copies": (
                f_missing_required if f_records is not None else mapped_pcs
            ),
            "held_out_fallback_pc_copies": f_held_out if f_records is not None else 0,
        },
        "instruction_map": {"product": map_contract.product},
        "promotion": {
            "functions": {
                "numerator": len(promoted_function_records),
                "denominator": len(functions),
            },
            "exact_pc_copies": {
                "numerator": sum(int(item["exact_pcs"]) for item in promoted_function_records),
                "denominator": mapped_pcs,
            },
            "exact_pcs": {
                "numerator": exact.published,
                "denominator": exact.denominator,
            },
        },
        "s_tier_published": decision == "PASS",
    }
    summary["artifact_identity"] = stable_digest({
        "schema": "sr_b2_structural_report_v1",
        "library": library.name,
        "decision": decision,
        "functions": object_count,
        "mapped_pcs": mapped_pcs,
        "violation_categories": summary["violation_categories"],
        "f_tier": summary["f_tier"],
        "instruction_map": summary["instruction_map"],
        "promotion": summary["promotion"],
    })
    write_json(output_dir / "sr-b2-summary.json", summary)
    _structural_progress(progress_callback, "complete", len(functions), len(functions), workers=workers)
    return summary


# Shares of the whole B2 stage; tools/sr_structural_verify.py reports 0-10%
# while it binds and looks up the static-stage cache.
STRUCTURAL_CACHE_SPAN: Final = (0.0, 10.0)
_F_TIER_SPAN: Final = (10.0, 15.0)
_PACKETS_SPAN: Final = (15.0, 40.0)
_OBJECTS_SPAN: Final = (40.0, 100.0)


def _structural_progress(
    callback: Callable[[Mapping[str, Any]], object] | None,
    phase: str,
    completed: int,
    total: int,
    *,
    workers: int = 1,
    span: tuple[float, float] = (0.0, 100.0),
    started: float | None = None,
) -> None:
    """Report one phase scaled into its share of the whole stage.

    ETA is phase-scoped and measured: only a counted pass with a start time
    reports one, so setup time never extrapolates over the object pass.
    """
    if callback is None:
        return
    low, high = span
    progress = low + (high - low) * (completed / total if total else 1.0)
    timing = {}
    if started is not None and completed > 0:
        timing["eta"] = (time.monotonic() - started) * max(0, total - completed) / completed
    try:
        callback({
            **timing,
            "eta_scope": "phase",
            "stage": "sr-b2-structural-verifier",
            "phase": phase,
            "progress": progress,
            "total_progress_all_tasks": progress,
            "items_completed": completed,
            "items_total": total,
            "cpus_active": min(workers, max(0, total - completed)),
            "cpus_total": workers,
        })
    except Exception:
        pass


def _audit_object(
    path: Path,
    records: Sequence[Mapping[str, Any]],
    entries: Sequence[Mapping[str, Any]],
    violations: _Violations,
    function_id: str,
    function: Any = None,
    image_base: int = 0,
    *,
    instruction_map_product: str = "embedded",
    local_subroutines: bool = False,
    return_tails: Mapping[str, int] | None = None,
) -> tuple[bytes, tuple[tuple[int, int], ...]]:
    catch_owner = bool(function is not None and function.catch_owner)
    with path.open("rb") as handle:
        elf = ELFFile(handle)
        text_section = elf.get_section_by_name(".text")
        map_section = elf.get_section_by_name(".sr_map")
        symtab = elf.get_section_by_name(".symtab")
        if text_section is None or not isinstance(symtab, SymbolTableSection):
            violations.add("object_sections", function_id, path.name)
            return b"", ()
        if instruction_map_product not in {"embedded", "stripped"} or (
            instruction_map_product == "embedded" and map_section is None
        ) or (
            instruction_map_product == "stripped" and map_section is not None
        ):
            violations.add("instruction_map_contract", function_id, path.name)
            return b"", ()
        text = text_section.data()
        map_data = map_section.data() if map_section is not None else None
        symbols = {symbol.name: symbol for symbol in symtab.iter_symbols()}
        eh_section = elf.get_section_by_name(_EH_SECTION)
        eh_index = next((index for index, section in enumerate(elf.iter_sections())
                         if section.name == _EH_SECTION), None)
        text_index = next(index for index, section in enumerate(elf.iter_sections())
                          if section.name == ".text")
        relocation_offsets: set[int] = set()
        text_relocations: list[tuple[int, int, str]] = []
        local_data_relocations: list[tuple[int, int, str, int, str, int]] = []
        eh_relocations: list[tuple[int, int, int]] = []
        for section in elf.iter_sections():
            if not isinstance(section, RelocationSection):
                continue
            target = elf.get_section(section["sh_info"])
            linked = elf.get_section(section["sh_link"])
            if target.name == _EH_SECTION:
                for relocation in section.iter_relocations():
                    symbol = linked.get_symbol(relocation["r_info_sym"])
                    eh_relocations.append((
                        int(relocation["r_offset"]), int(relocation["r_info_type"]),
                        int(relocation["r_addend"]) if symbol["st_shndx"] == text_index
                        and symbol["st_info"]["type"] == "STT_SECTION" else -1,
                    ))
                continue
            if target.name != ".text":
                continue
            for relocation in section.iter_relocations():
                relocation_offset = int(relocation["r_offset"])
                relocation_offsets.add(relocation_offset)
                symbol = linked.get_symbol(relocation["r_info_sym"])
                addend = int(relocation["r_addend"]) if section.is_RELA() else 0
                relocation_type = int(relocation["r_info_type"])
                text_relocations.append((relocation_offset, relocation_type, symbol.name))
                if (catch_owner and eh_index is not None and symbol["st_shndx"] == eh_index
                        and symbol["st_info"]["type"] == "STT_SECTION"):
                    continue
                if (local_subroutines and symbol['st_shndx'] == text_index
                        and symbol['st_info']['type'] == 'STT_SECTION'
                        and _private_capture_relocation(text, records, relocation_offset,
                                                        int(relocation['r_info_type']),
                                                        int(relocation['r_addend']))):
                    continue
                if symbol.name == 'sr_rt_region_cache_enabled':
                    owner = next((row for row in records if row.get('engine_region')
                                  and 'guard_offset' not in row['engine_region']
                                  and row['rva'] == row['engine_region']['entry_rva']
                                  and int(row['host_start']) <= relocation_offset < int(row['host_start'])+8), None)
                    if (owner is not None and (relocation_offset-int(owner['host_start']),
                            int(relocation['r_info_type'])) in {(0, 311), (4, 312)}
                            and int(relocation['r_addend']) == 0):
                        continue
                local_data_relocations.append((relocation_offset, relocation_type,
                    symbol.name, int(symbol["st_shndx"]) if isinstance(symbol["st_shndx"], int)
                    and section.is_RELA() else -1, symbol["st_info"]["type"], addend))
        data_ranges = mapping_data_ranges(symtab.iter_symbols(), text_index, len(text))
        data_offsets = {offset for start, end in data_ranges for offset in range(start, end, 4)}
        eh_data = eh_section.data() if eh_section is not None else None
    permission_references = _intrinsic_permission_relocations(
        text, records, local_data_relocations,
    )
    literal_references = local_literal_references(
        text, local_data_relocations, text_index, data_ranges, register=16)
    for relocation_offset, relocation_type, symbol_name, symbol_section, symbol_type, addend in local_data_relocations:
        if _ALLOWED_EXTERNAL.fullmatch(symbol_name):
            continue
        if ((relocation_offset, relocation_type) in literal_references
                or (relocation_offset, relocation_type) in permission_references):
            continue
        violations.add("external_branch", function_id, symbol_name or "<anonymous>")
    if catch_owner != (eh_data is not None):
        violations.add("catch_table", function_id, path.name)
    elif catch_owner:
        _audit_pad_table(eh_data, eh_relocations, records, function, image_base,
                         violations, function_id)

    if map_data is not None and len(map_data) != 20 * len(records):
        violations.add("map_section_size", function_id, path.name)
    spans: list[tuple[int, int]] = []
    cold_spans: list[tuple[int, int]] = []
    previous_end = 0
    for index, record in enumerate(records):
        if function is not None and record.get("guest_pc") != (
            image_base + int(record["rva"])
        ) & 0xFFFF_FFFF:
            violations.add("source_guest_pc_binding", function_id, f"record={index}")
        start = int(record.get("host_start", -1))
        end = int(record.get("host_end", -1))
        if start < previous_end or start < 0 or end <= start or end > len(text) or start % 4 or end % 4:
            violations.add("host_range", function_id, f"record={index}")
            continue
        previous_end = end
        spans.append((start, end))
        region = record.get('engine_region')
        if isinstance(region, Mapping) and 'guard_offset' in region:
            suffix = f"{record['rva']:08x}"
            guard = symbols.get(f"sr_region_guard_{suffix}")
            cold = symbols.get(f"sr_region_cold_{suffix}")
            displacement = region.get('cold_offset')
            if (region['guard_offset'] != 0 or guard is None or guard['st_value'] != start
                    or guard['st_shndx'] != text_index or start in relocation_offsets
                    or text[start:start+4] != b'\x1f\x20\x03\xd5'
                    or type(displacement) is not int or not 0 < displacement < 1 << 27
                    or cold is None or cold['st_shndx'] != text_index
                    or cold['st_value'] != start + displacement):
                violations.add('engine_region_guard', function_id, f'invalid guard=record={index}')
        if isinstance(region, Mapping) and region.get('outlined') is True:
            from .sr_engine_observation import cold_extent
            try:
                cold_start, cold_end = cold_extent(record)
            except (InputError, KeyError, TypeError):
                violations.add('engine_region', function_id, f'invalid cold span=record={index}')
            else:
                if (cold_start < 0 or cold_start % 4 or cold_end % 4
                        or cold_end > len(text) or cold_end <= cold_start):
                    violations.add('engine_region', function_id, f'cold span out of object=record={index}')
                else:
                    cold_spans.append((cold_start, cold_end))
        if map_data is not None and 20 * index + 20 <= len(map_data):
            (guest, isa, size, reserved0, reserved1, embedded_start,
             embedded_end, hash_prefix) = struct.unpack_from(
                "<IBBBBIII", map_data, 20 * index,
            )
            expected_prefix = int(str(record.get("template_hash", "0"))[:8], 16)
            if (
                guest != int(record["guest_pc"])
                or isa != {"A32": 1, "T16": 2, "T32": 3}.get(record["isa"])
                or size != int(record["size"])
                or reserved0 != 0
                or reserved1 != 0
                or embedded_start != start
                or embedded_end != end
                or hash_prefix != expected_prefix
            ):
                violations.add("embedded_map", function_id, f"record={index}")

    all_spans = sorted((*spans, *cold_spans))
    for previous, current in zip(all_spans, all_spans[1:]):
        if current[0] < previous[1]:
            violations.add('host_range_overlap', function_id,
                           f'offset=0x{current[0]:x}')
    _audit_product_transfer_relocations(
        text, records, spans, text_relocations, violations, function_id,
    )

    host_starts = {int(record["rva"]): int(record["host_start"]) for record in records}
    allowed = bytearray(len(text))
    for start, end in all_spans:
        allowed[start:end] = b"\x01" * (end - start)
    for entry in entries:
        symbol_name = entry.get("symbol")
        if not isinstance(symbol_name, str) or re.fullmatch(
            r"sr_f_[0-9a-f]{8}", symbol_name
        ) is None:
            continue
        symbol = symbols.get(symbol_name) if isinstance(symbol_name, str) else None
        if symbol is None or symbol["st_shndx"] == "SHN_UNDEF":
            violations.add("entry_symbol", function_id, str(symbol_name))
            continue
        offset = int(symbol["st_value"])
        push = (((0xB90017BB, 0xFFFFFFFF),) if local_subroutines else ()) + (
            _CATCH_PUSH_WORDS if catch_owner else ())
        prefix_bytes = 4 * (len(_ENTRY_WORDS) + len(push))
        # A stub whose entry PC starts right after the frame falls through;
        # every other stub ends with its `B` to the entry PC.
        entry_rva = entry.get("rva", (int(symbol_name[5:], 16) - image_base) & 0xFFFF_FFFF)
        falls_through = host_starts.get(entry_rva) == offset + prefix_bytes
        stub_bytes = prefix_bytes + (0 if falls_through else 4)
        if offset + stub_bytes > len(text):
            violations.add("entry_frame", function_id, str(symbol_name))
            continue
        words = struct.unpack_from(f"<{stub_bytes // 4}I", text, offset)
        if (words[:4] != _ENTRY_WORDS
                or not falls_through and words[-1] & 0x7C00_0000 != 0x1400_0000
                or any(word & mask != value
                       for word, (value, mask) in zip(words[4:], push))):
            violations.add("entry_frame", function_id, str(symbol_name))
        allowed[offset:offset + stub_bytes] = b"\x01" * stub_bytes
    for name, size in (return_tails or {}).items():
        # shared-return-tails: the source tail, already proved to be the
        # complete return of each member, owns exactly its instructions.
        symbol = symbols.get(name)
        start = int(symbol["st_value"]) if symbol is not None else -1
        if (symbol is None or symbol["st_shndx"] != text_index or start % 4
                or start + size > len(text) or any(allowed[start:start + size])):
            violations.add("shared_return_tail", function_id, name)
            continue
        allowed[start:start + size] = b"\x01" * size
    offset = 0
    while offset < len(text):
        if allowed[offset]:
            offset += 4
            continue
        if offset + 8 <= len(text):
            word = int.from_bytes(text[offset:offset + 4], "little")
            if word & 0xFFE0_001F == 0xD420_0000:
                allowed[offset:offset + 8] = b"\x01" * 8
                offset += 8
                continue
        violations.add("unmapped_host_instruction", function_id, f"offset=0x{offset:x}")
        offset += 4
    from .sr_engine_remat import reentry_groups
    try:
        hot_only = sorted((group[0]['host_start'], group[-1]['host_end'])
                          for group in reentry_groups(records))
    except (AttributeError, KeyError, ValueError, TypeError):
        hot_only = []  # The record-level audit reports the malformed metadata.
    hot_only_starts = [start for start, _ in hot_only]
    for offset in range(0, len(text), 4):
        if offset in data_offsets or offset in relocation_offsets:
            continue
        target = _direct_branch_target(int.from_bytes(text[offset:offset + 4], "little"), offset)
        if target is not None and (
            target < 0 or target >= len(text) or target % 4 or target in data_offsets
        ):
            violations.add("branch_target", function_id, f"offset=0x{offset:x}")
        if target is not None and hot_only:
            at = bisect_right(hot_only_starts, target) - 1
            if at >= 0:
                start, end = hot_only[at]
                if start < target < end and not start <= offset < end:
                    violations.add('engine_reentry', function_id, 'external branch into hot member')
        if offset and offset - 4 not in data_offsets and _a53_835769_pair(
                int.from_bytes(text[offset - 4:offset], "little"),
                int.from_bytes(text[offset:offset + 4], "little")):
            violations.add("a53_erratum_835769", function_id, f"offset=0x{offset:x}")
    return text, tuple(all_spans)


def _a53_835769_pair(previous: int, word: int) -> bool:
    """Cortex-A53 erratum 835769: a memory access falling into a 64-bit MAC.

    Matches binutils' fix: MADD/MSUB/[SU]MADDL/[SU]MSUBL with an X result and
    a non-XZR accumulator, directly after any load, store or prefetch. LLD
    does not repair assembly input, so the translated object must avoid it.
    """
    multiply_accumulate = (word & 0xFF00_0000 == 0x9B00_0000
                           and (word >> 21) & 7 in (0, 1, 5) and (word >> 10) & 31 != 31)
    return multiply_accumulate and previous & 0x0A00_0000 == 0x0800_0000


def _audit_pad_table(
    data: bytes,
    relocations: Sequence[tuple[int, int, int]],
    records: Sequence[Mapping[str, Any]],
    function: Any,
    image_base: int,
    violations: _Violations,
    function_id: str,
) -> None:
    """``struct sr_eh_function`` + pads must name exactly the expected pads."""

    thumb = int(function.mode == "thumb")
    pads = sorted(function.catch_pads)
    low = min(pc.rva for pc in function.pcs)
    high = max(pc.rva + pc.size for pc in function.pcs)
    host = {int(record["rva"]): int(record["host_start"]) for record in records}
    expected_size = 24 + 16 * len(pads)
    if len(data) != expected_size:
        violations.add("catch_table", function_id, "size")
        return
    header = struct.unpack_from("<4I", data, 0)
    if header != ((image_base + low) & 0xFFFF_FFFF, (image_base + high) & 0xFFFF_FFFF,
                  len(pads), 0):
        violations.add("catch_table", function_id, "descriptor")
    by_offset = {offset: (kind, addend) for offset, kind, addend in relocations}
    # R_AARCH64_ABS64 == 257.  The descriptor's pads pointer is section-
    # relative; every pad host address is .text + the pad's host start.
    if by_offset.get(16, (None,))[0] != 257:
        violations.add("catch_table", function_id, "pads_pointer")
    for index, pad in enumerate(pads):
        offset = 24 + 16 * index
        guest, reserved = struct.unpack_from("<2I", data, offset)
        kind, addend = by_offset.get(offset + 8, (None, None))
        if (guest != ((image_base + pad) | thumb) & 0xFFFF_FFFF or reserved != 0
                or kind != 257 or addend != host.get(pad)):
            violations.add("catch_table", function_id, f"pad=0x{pad:x}")
    if len(relocations) != 1 + len(pads):
        violations.add("catch_table", function_id, "relocations")


def _local_literal_relocation(
    text: bytes, offset: int, relocation_type: int, symbol_section: int,
    text_section: int, symbol_type: str, addend: int, data_offsets: set[int],
    relocations: Sequence[tuple[int, int, str, int, str, int]],
) -> bool:
    """Single-reference adapter for callers with word-based data coordinates."""
    ranges = []
    for point in sorted(data_offsets):
        if ranges and ranges[-1][1] == point:
            ranges[-1] = (ranges[-1][0], point+4)
        else:
            ranges.append((point, point+4))
    requested = (offset, relocation_type)
    if (symbol_section != text_section or symbol_type != 'STT_SECTION'
            or not any(row[0:2] == requested and row[3:] == (symbol_section, symbol_type, addend)
                       for row in relocations)):
        return False
    return requested in local_literal_references(
        text, relocations, text_section, ranges, register=16)


def _direct_branch_target(word: int, offset: int) -> int | None:
    if word & 0x7C00_0000 == 0x1400_0000:  # b / bl
        return offset + _sign_extend(word & 0x03FF_FFFF, 26) * 4
    if word & 0xFF00_0010 == 0x5400_0000:  # b.cond
        return offset + _sign_extend((word >> 5) & 0x7_FFFF, 19) * 4
    if word & 0x7E00_0000 == 0x3400_0000:  # cbz / cbnz
        return offset + _sign_extend((word >> 5) & 0x7_FFFF, 19) * 4
    if word & 0x7E00_0000 == 0x3600_0000:  # tbz / tbnz
        return offset + _sign_extend((word >> 5) & 0x3FFF, 14) * 4
    return None


def _sign_extend(value: int, bits: int) -> int:
    sign = 1 << (bits - 1)
    return (value ^ sign) - sign


_SOURCE_RANGE_MARKER = re.compile(r"\.Lg(e?)_([0-9a-f]{8}):")


def _source_body_lookup(source: str) -> Callable[[int], str]:
    """Index the first start and its first following end for each guest PC."""
    starts = {}
    ranges = {}
    for marker in _SOURCE_RANGE_MARKER.finditer(source):
        rva = int(marker[2], 16)
        if not marker[1]:
            starts.setdefault(rva, marker.end())
        elif rva in starts:
            ranges.setdefault(rva, (starts[rva], marker.start()))

    def body_at(rva: int) -> str:
        start, end = ranges.get(rva, (0, 0))
        return source[start:end]

    return body_at


def _audit_reentry(records, source, violations, function_id, *, enabled):
    from .sr_engine_remat import encode_recipes, reentry_groups, reentry_recipes

    try:
        groups = tuple(reentry_groups(records))
    except (KeyError, AttributeError, ValueError, TypeError):
        violations.add('engine_reentry', function_id, 'invalid region members')
        return
    if not groups:
        return
    if not enabled:
        violations.add('engine_reentry', function_id, 'undeclared re-entry policy')
        return
    body_at = _source_body_lookup(source)
    for members in groups:
        # B2 also reassembles this source and checks the object bytes and
        # relocations. Re-derive scratch state from the bound hot bodies.
        bodies = [_product_body_lines(body_at(row['rva']), row) for row in members]
        last = members[-1]['rva']
        derived = reentry_recipes(bodies, f'.Lge_{last:08x}') if all(bodies) else None
        try:
            expected = None if derived is None else [tuple(encode_recipes(row)) for row in derived]
            actual = [tuple(encode_recipes(row['engine_reentry']['recipes'])) for row in members]
        except (KeyError, ValueError, TypeError, IndexError):
            actual, expected = (), None
        if actual != expected:
            violations.add('engine_reentry', function_id, 'hot scratch recipes differ')


def _private_capture_relocation(text, records, offset, kind, addend):
    """Only a private call's captured resume at its own mapped end is local data."""
    record = next((record for record in records if record.get('transfer') == 'local_call'
                   and int(record['host_start']) <= offset < int(record['host_end'])), None)
    if record is None or addend != int(record['host_end']) or offset+4 > len(text):
        return False
    word = int.from_bytes(text[offset:offset+4], 'little')
    return ((kind == 275 and word & 0x9F00001F == 0x90000011)
            or (kind == 277 and word & 0xFFC003FF == 0x91000231))


def _binding_object_facts(path):
    with path.open('rb') as stream:
        elf = ELFFile(stream)
        text = elf.get_section_by_name('.text').data()
        relocations = []
        for section in elf.iter_sections():
            if not isinstance(section, RelocationSection) or elf.get_section(section['sh_info']).name != '.text':
                continue
            symbols = elf.get_section(section['sh_link'])
            for relocation in section.iter_relocations():
                symbol = symbols.get_symbol(relocation['r_info_sym'])
                target = symbol['st_shndx']
                target = elf.get_section(target).name if type(target) is int else target
                relocations.append((int(relocation['r_offset']), int(relocation['r_info_type']),
                                    symbol.name, target, int(relocation['r_addend'])))
        return text, tuple(relocations)


def _audit_binding_object_bytes(source, product, workspace, violations, function_id):
    """Bind independently checked product assembly to every actual object byte.

    The source transfer sequence is reconstructed from source semantics below.
    Reassembly checks the object too, including local capture relocation addends;
    accepting a source text pattern alone cannot admit altered machine code.
    """
    assembler = shutil.which('aarch64-linux-gnu-as') or shutil.which('as')
    if not assembler:
        violations.add('product_binding_assembly', function_id, 'assembler unavailable')
        return
    with tempfile.TemporaryDirectory(prefix='binding-check-', dir=workspace) as temporary:
        expected = Path(temporary)/'expected.o'
        result = subprocess.run([assembler, '-march=armv8-a', '-o', str(expected), str(source)],
                                capture_output=True)
        if result.returncode:
            violations.add('product_binding_assembly', function_id, 'assembly failed')
        elif _binding_object_facts(expected) != _binding_object_facts(product):
            violations.add('product_binding_object_bytes', function_id, 'text or relocation differs')


def _intrinsic_permission_relocations(text, records, relocations):
    """Bind GOT loads of the runtime permission table to guarded intrinsic code."""
    symbol = 'sr_rt_window_permissions'
    candidates = {offset: kind for offset, kind, name, section, _, addend in relocations
                  if name == symbol and section == -1 and addend == 0}
    if not candidates:
        return set()
    relocation_counts = Counter(offset for offset, *_ in relocations)
    accepted = set()
    for record in records:
        region = record.get('engine_region')
        lowering = record.get('engine_lowering')
        if (not isinstance(region, Mapping) or not isinstance(lowering, Mapping)
                or region.get('entry_rva') != record['rva'] or region.get('last_rva') != record['rva']
                or region.get('guard_offset') != 0
                or not any(isinstance(rule, str) and rule.startswith('native-intrinsic:')
                           for rule in lowering.get('rules', ()))):
            continue
        start, end = record['host_start'], record['host_end']
        cold_offset = region.get('cold_offset')
        if (type(cold_offset) is not int or not 0 <= start < end <= len(text)
                or not 0 < cold_offset < len(text) - start or cold_offset % 4):
            continue
        cold = start + cold_offset
        if region.get('outlined') is True:
            if cold < end:
                continue
        elif cold >= end:
            continue
        else:
            end = cold
        for offset in range(start + 4, end - 32, 4):
            if (candidates.get(offset) != 311 or candidates.get(offset + 4) != 312
                    or relocation_counts[offset] != 1 or relocation_counts[offset + 4] != 1
                    or relocation_counts[offset - 4]
                    or any(relocation_counts[at] for at in range(offset + 8, offset + 36, 4))):
                continue
            before, page, load, pointer, high, index, acquire, low, shift, after = (
                struct.unpack_from('<10I', text, offset - 4))
            address = (high >> 5) & 31
            if (page == 0x9000000B and load == 0xF940016B
                    and pointer in {0xF940016B, 0xF940056B}
                    and address in {0, 1, 13}
                    and high == 0x53167C0C | (address << 5)
                    and low == 0x53107C0C | (address << 5)
                    and index == 0x8B2C4D6B and acquire == 0xC8DFFD6B and shift == 0x9ACC256B
                    and before & 0xFFF8001F == 0x3760000B
                    and after & 0xFFF8001F == 0x3600000B
                    and _direct_branch_target(before, offset - 4) == cold
                    and _direct_branch_target(after, offset + 32) == cold):
                accepted.update(((offset, 311), (offset + 4, 312)))
    return accepted


def _audit_product_transfer_relocations(
    text: bytes,
    records: Sequence[Mapping[str, Any]],
    spans: Sequence[tuple[int, int]],
    relocations: Sequence[tuple[int, int, str]],
    violations: _Violations,
    function_id: str,
) -> None:
    """Bind prefix-only control ranges to their product object transfers."""

    mapped_starts = {start for start, _ in spans}
    by_rva = {int(record["rva"]): record for record in records}
    by_offset = sorted(enumerate(relocations), key=lambda pair: pair[1][0])
    offsets = [item[0] for _, item in by_offset]
    for record in records:
        transfer = str(record.get("transfer", ""))
        if transfer not in _PRODUCT_PREFIX_TRANSFERS:
            continue
        rva = int(record["rva"])
        start = int(record.get("host_start", -1))
        end = int(record.get("host_end", -1))
        if start < 0 or end > len(text) or end <= start:
            continue
        first = bisect_left(offsets, start)
        last = bisect_left(offsets, end, lo=first)
        # Preserve the object relocation order within each audited range.
        local_relocations = [item for _, item in sorted(by_offset[first:last])]
        valid = False
        if transfer == 'local_call':
            valid = (len(local_relocations) == 2
                     and local_relocations[0][1] == 275 and local_relocations[1][1] == 277
                     and local_relocations[1][0] == local_relocations[0][0]+4
                     and all(not item[2] for item in local_relocations))
        elif transfer == 'local_subroutine_return':
            valid = not local_relocations
        elif transfer in ("local", "local_noreturn_call"):
            # A regional entry can itself be a guest branch. Its independently
            # bound enable guard has GOT relocations before the local transfer.
            region = record.get('engine_region', {})
            guard_relocations = [
                (start, 311, 'sr_rt_region_cache_enabled'),
                (start + 4, 312, 'sr_rt_region_cache_enabled'),
            ]
            if (isinstance(region, Mapping)
                    and region.get('entry_rva') == rva
                    and region.get('control_flow') is True
                    and region.get('outlined') is True
                    and local_relocations == guard_relocations
                    and end - start >= 16):
                words = struct.unpack_from('<III', text, start)
                if (words[0] & 0x9F00001F == 0x9000000B
                        and words[1] & 0xFFC003FF == 0xF940016B
                        and words[2] == 0xB940016B):
                    local_relocations = []
            targets = [
                _direct_branch_target(
                    int.from_bytes(text[offset:offset + 4], "little"), offset,
                )
                for offset in range(start, end, 4)
            ]
            # A loop back-edge to a guarded region entry lands on the entry's
            # promoted label, after its guard and lane loads. Accept only a
            # target strictly inside that entry's own range; B2's regional
            # CFG check binds the source branch to that exact label.
            inside_entry = None
            entry = (by_rva.get(region.get('entry_rva'))
                     if isinstance(region, Mapping) and region.get('control_flow') is True
                     else None)
            if (entry is not None and entry.get('engine_region', {}).get('entry_rva')
                    == region.get('entry_rva')
                    and entry.get('engine_region', {}).get('last_rva') == region.get('last_rva')):
                inside_entry = (int(entry.get('host_start', -1)), int(entry.get('host_end', -1)))
            valid = not local_relocations and any(
                target in mapped_starts
                or (inside_entry is not None and inside_entry[0] < target < inside_entry[1])
                for target in targets if target is not None
            )
        else:
            expected = {
                "call": (_R_AARCH64_CALL26, None, 0x9400_0000),
                "call_fallthrough_entry": (_R_AARCH64_CALL26, None, 0x9400_0000),
                "image_call": (_R_AARCH64_CALL26, None, 0x9400_0000),
                "dispatch_call": (_R_AARCH64_CALL26, "sr_dispatch_call", 0x9400_0000),
                "dispatch_jump": (_R_AARCH64_JUMP26, "sr_dispatch_jump", 0x1400_0000),
                "dispatch_jump_or_return": (_R_AARCH64_JUMP26, "sr_dispatch_jump", 0x1400_0000),
                "continuation": (_R_AARCH64_JUMP26, None, 0x1400_0000),
                "tail": (_R_AARCH64_JUMP26, None, 0x1400_0000),
            }[transfer]
            if len(local_relocations) == 1:
                offset, kind, symbol = local_relocations[0]
                word = int.from_bytes(text[offset:offset + 4], "little")
                symbol_ok = (
                    re.fullmatch(r"sr_fc_[0-9a-f]{8}", symbol) is not None
                    if transfer == "continuation" else symbol == expected[1]
                )
                if transfer in {"call", "call_fallthrough_entry", "tail", "image_call"}:
                    symbol_ok = re.fullmatch(r"sr_f_[0-9a-f]{8}", symbol) is not None
                valid = (
                    kind == expected[0]
                    and symbol_ok
                    and word & 0xFC00_0000 == expected[2]
                )
        if not valid:
            violations.add(
                "product_transfer_relocation", function_id, f"rva=0x{rva:x}",
            )


@dataclass(frozen=True)
class _SourceControlIndex:
    pcs: Mapping[int, Any]
    long_function: bool

    @classmethod
    def for_function(cls, function):
        pcs = {}
        size = 0
        for pc in getattr(function, "pcs", ()):
            pcs.setdefault(pc.rva, pc)
            size += pc.size
        return cls(pcs, size >= LONG_BRANCH_GUEST_BYTES)


def _expected_product_control_lines(
    function: Any,
    record: Mapping[str, Any],
    product_entries: set[str] | frozenset[str],
    local_subroutines: frozenset[int] = frozenset(),
    tail_targets: Mapping[int, str] | None = None,
    *,
    stack_alignment: bool = False,
    private_frame: bool | None = None,
    source_index: _SourceControlIndex | None = None,
    size_options: frozenset[str] = frozenset(),
    image_calls: Mapping[int, Any] | None = None,
    noreturn_calls: frozenset[int] = frozenset(),
) -> tuple[str, ...] | None:
    """Regenerate the exact binding, applying only declared rewrites."""

    private_frame = bool(local_subroutines) if private_frame is None else private_frame
    index = source_index or _SourceControlIndex.for_function(function)
    lines = _template_control_lines(function, record, product_entries, local_subroutines, tail_targets,
                                   private_frame=private_frame, source_index=index,
                                   size_options=size_options, image_calls=image_calls,
                                   noreturn_calls=noreturn_calls)
    from .sr_guest_optimizations import STACK_RULE
    from .sr_size_rewrites import BODY_RULES, RULE_OPTIONS, apply_body_rules
    rules = record.get('engine_lowering', {}).get('rules', ())
    # Runtime owners may retain their complete guarded baseline bodies even
    # when the library enables stack optimization. A library option alone
    # does not establish that this instruction was rewritten. The annotation
    # selects the expected form; source decoding still proves eligibility.
    if (lines is not None and stack_alignment and STACK_RULE in rules
            and _stack_aligned_access(index, record)):
        from .sr_guest_optimizations import drop_stack_alignment
        from .sr_memory_alignment import memory_alignment_guard
        guest = record["guest_pc"]
        guard = memory_alignment_guard(4, TemplateContext(guest, get_sr_contract(), guest_pc=guest))
        lines = tuple(drop_stack_alignment(list(lines), guard)[0])
    body_rules = frozenset(rule for rule in rules if rule in BODY_RULES)
    from .sr_vfp_layout import OPTION as VFP_LAYOUT_OPTION, RULE as VFP_LAYOUT_RULE, scalar_lanes
    layout = VFP_LAYOUT_RULE in rules
    if lines is None or not body_rules and not layout:
        return lines
    # Size rewrites are pure functions of the lines: reapply exactly the
    # recorded ones, each only when the library declares its option.
    if not {RULE_OPTIONS[rule] for rule in body_rules} <= size_options:
        return None
    if body_rules:
        lines = apply_body_rules(lines, record["guest_pc"], body_rules,
                                 independent=record.get('engine_region') is None)[0]
    if layout:
        # The emitter rewrites every body after its size rules (sr_vfp_layout).
        if VFP_LAYOUT_OPTION not in size_options:
            return None
        lines = scalar_lanes(lines, optimize='engine_region' not in record
                             and 'engine_reentry' not in record)[0]
    return lines


def _stack_aligned_access(index: _SourceControlIndex, record: Mapping[str, Any]) -> bool:
    """Mirror the emitter's rule: the word-alignment guard is dropped for SP-relative PCs."""
    from .sr_guest_optimizations import stack_word_aligned
    rva = int(record["rva"])
    pc = index.pcs.get(rva)
    if pc is None:
        return False
    try:
        decoded = decode_instance(TemplateInstance(pc.isa, pc.encoding, pc.it_cond, {}), record["guest_pc"])
    except (UnsupportedEncoding, ControlUnsupported):
        return False
    return stack_word_aligned(decoded)


def _template_control_lines(
    function: Any,
    record: Mapping[str, Any],
    product_entries: set[str] | frozenset[str],
    local_subroutines: frozenset[int] = frozenset(),
    tail_targets: Mapping[int, str] | None = None,
    *, private_frame: bool | None = None, source_index: _SourceControlIndex | None = None,
    size_options: frozenset[str] = frozenset(),
    image_calls: Mapping[int, Any] | None = None,
    noreturn_calls: frozenset[int] = frozenset(),
) -> tuple[str, ...] | None:
    """Rebuild one prefix-only binding from decoded semantics and packet facts."""

    private_frame = bool(local_subroutines) if private_frame is None else private_frame
    rva = int(record["rva"])
    transfer = str(record.get("transfer", ""))
    index = source_index or _SourceControlIndex.for_function(function)
    pc = index.pcs.get(rva)
    guest = record.get("guest_pc")
    if pc is None or type(guest) is not int:
        return None
    instance = TemplateInstance(pc.isa, pc.encoding, pc.it_cond, {})
    try:
        template = control_template(
            instance,
            TemplateContext(guest, get_sr_contract(), guest_pc=guest),
        )
    except (UnsupportedEncoding, ControlUnsupported):
        return None
    labels = index.pcs.keys()
    if transfer == "call_fallthrough_entry":
        # BL to the next guest PC where the packet ends: the emitter binds the
        # qualified link value, then calls the next function's product entry.
        if (not template.elided or not template.links or template.condition is not None
                or template.static_target is None or pc.rva + pc.size in labels
                or (template.static_target & ~1) != (guest + pc.size) & 0xFFFF_FFFF
                or record.get('fp_status_liveness') not in (None, 'lazy-guest-transfer')):
            return None
        symbol = entry_symbol(template.static_target & ~1)
        if symbol not in product_entries:
            return None
        return (*template.value, f"bl {symbol}")
    boundary_branch = (template.elided and not template.links
                       and pc.rva + pc.size not in labels)
    if template.elided and not boundary_branch:
        return None
    # Large owners may keep direct local branches when emission recorded a
    # bounded fit; a forged form cannot assemble out of range or match.
    long_function = index.long_function and record.get('branch_form') != 'short'
    transfer_lines: tuple[str, ...]
    proof = function.terminal_indirect.get(rva)
    long_form = True
    if transfer in {"call", "local", "continuation", "local_call", "local_noreturn_call", "tail"}:
        if template.static_target is None:
            return None
        target_guest = template.static_target & ~1
        image_base = (guest - rva) & 0xFFFF_FFFF
        target_rva = (target_guest - image_base) & 0xFFFF_FFFF
        target_pc = index.pcs.get(target_rva)
        is_call = template.links or rva in function.call_branches
        if transfer == 'local_call':
            if not is_call or target_pc is None or target_rva not in local_subroutines or (
                (target_pc.isa != 'A32') != bool(template.static_target & 1)
            ):
                return None
            resume = f'.Lsr_local_call_return_{rva:08x}'
            transfer_lines = ('sub sp, sp, #16', 'stp w10, w27, [sp]',
                              f'adrp x17, {resume}', f'add x17, x17, :lo12:{resume}',
                              'str x17, [sp, #8]', f'b .Lg_{target_rva:08x}', f'{resume}:')
        elif transfer == 'local_noreturn_call':
            if not is_call or target_pc is None or target_rva not in noreturn_calls or (
                (target_pc.isa != 'A32') != bool(template.static_target & 1)
            ):
                return None
            transfer_lines = (f'b .Lg_{target_rva:08x}',)
        elif transfer == "call":
            symbol = entry_symbol(target_guest)
            if not is_call or symbol not in product_entries:
                return None
            transfer_lines = (f"bl {symbol}",)
        elif is_call:
            return None
        elif transfer == "tail":
            symbol = entry_symbol(target_guest)
            if (target_pc is not None or symbol not in product_entries
                    or function.tail_edges.get(rva) != "function_entry"):
                return None
            if tail_targets is not None and (
                target_rva not in tail_targets
                or (tail_targets[target_rva] != "A32") != bool(template.static_target & 1)
            ):
                return None
            transfer_lines = (
                *(() if not function.catch_owner else CATCH_POP_LINES),
                "ldp x29, x30, [sp], #32", f"b {symbol}",
            )
        elif transfer == "local":
            if target_pc is None or (
                (target_pc.isa != "A32") != bool(template.static_target & 1)
            ):
                return None
            transfer_lines = (f"b .Lg_{target_rva:08x}",)
            long_form = long_function
        else:
            symbol = continuation_symbol(target_guest)
            if target_pc is not None or symbol not in product_entries:
                return None
            transfer_lines = (
                *(() if not function.catch_owner else CATCH_POP_LINES),
                f"b {symbol}",
            )
    elif transfer == "image_call":
        # image-words: B2 re-derived the proof from the image and the owner.
        proof = (image_calls or {}).get(rva)
        if (proof is None or 'image-words' not in size_options
                or template.static_target is not None
                or not (template.links or rva in function.indirect_call_idioms)):
            return None
        image_base = (guest - rva) & 0xFFFF_FFFF
        target_rva = ((proof.target & ~1) - image_base) & 0xFFFF_FFFF
        symbol = entry_symbol(proof.target & ~1)
        if symbol not in product_entries or (tail_targets is not None and (
                target_rva not in tail_targets
                or (tail_targets[target_rva] != "A32") != bool(proof.target & 1))):
            return None
        transfer_lines = (f"bl {symbol}",)
        if template.value and _is_pc_load(instance, guest):
            # A proved PC load keeps nothing but the call.
            return _with_status_observation(record, rva, transfer_lines)
    elif transfer == "dispatch_call":
        if (
            template.static_target is not None
            or not (template.links or rva in function.indirect_call_idioms)
        ):
            return None
        transfer_lines = ("bl sr_dispatch_call",)
    elif transfer in {'dispatch_jump', 'dispatch_jump_or_return'}:
        if (
            template.static_target is not None
            or template.links != (proof == LINKED_JUMP)
            or rva in function.indirect_call_idioms
            or rva in function.returns
            or rva in function.jump_tables
            or private_frame
            or proof in RESTORE_PROOFS or proof == CONTEXT_RETURN
            or proof == LINKED_JUMP and transfer != 'dispatch_jump'
        ):
            return None
        exit_lines = (
            *(() if not function.catch_owner else CATCH_POP_LINES),
            "ldp x29, x30, [sp], #32",
        )
        if transfer == 'dispatch_jump_or_return':
            other = f'.Lsr_jump_dispatch_{rva:08x}'
            transfer_lines = ('ldr w17, [x29, #16]', 'eor w17, w17, w16',
                              f'cbnz w17, {other}', *exit_lines, 'ret', f'{other}:',
                              *exit_lines, 'b sr_dispatch_jump')
        else:
            transfer_lines = (*exit_lines, 'b sr_dispatch_jump')
    elif transfer == 'return':
        if (private_frame or (rva not in function.returns) != (proof == CONTEXT_RETURN)
                or template.static_target is not None or template.links):
            return None
        check = ('ldr w17, [x29, #16]', 'eor w17, w17, w16')
        exit_lines = (*(() if not function.catch_owner else CATCH_POP_LINES),
                      'ldp x29, x30, [sp], #32', 'ret')
        from .sr_size_rewrites import TRUSTED_RETURN_RULE
        if TRUSTED_RETURN_RULE in record.get('engine_lowering', {}).get('rules', ()):
            if 'trusted-returns' not in size_options:
                return None
            transfer_lines = exit_lines
        elif proof == CONTEXT_RETURN:
            transfer_lines = exit_lines
        elif long_function:
            ok = f'.Lsr_ret_ok_{rva:08x}'
            transfer_lines = (*check, f'cbz w17, {ok}',
                f"brk #{trap_immediate('SR_RET_MISMATCH', get_sr_contract())}",
                f'.word 0x{guest:08x}', ok+':', *exit_lines)
        else:
            transfer_lines = (*check, f'cbnz w17, .Lsr_ret_mismatch_{rva:08x}', *exit_lines)
    elif transfer == 'local_subroutine_return':
        if (not private_frame or rva not in function.returns or function.catch_owner
                or template.static_target is not None or template.links):
            return None
        transfer_lines = _expected_private_return_lines(rva, guest)
    elif transfer == 'local_jump_dispatch_or_return':
        if (not private_frame or rva in function.returns or rva in function.jump_tables
                or function.catch_owner or proof is not None or pc.ownership == 'owned_packet'
                or template.static_target is not None or template.links):
            return None
        transfer_lines = (*_expected_private_return_lines(rva, guest)[:-2],
                          'mov sp, x29', 'ldp x29, x30, [sp], #32', 'b sr_dispatch_jump')
    elif transfer == 'jump_table':
        from .sr_jump_tables import LINEAR_JUMP_TABLE_MAX_TARGETS, balanced_jump_dispatch
        if rva not in function.jump_tables or template.static_target is not None or template.links:
            return None
        targets = sorted(set(function.jump_tables[rva]))
        if not set(targets) <= labels:
            return None
        image_base = (guest-rva) & 0xffffffff
        thumb = int(pc.isa != 'A32')
        failure = f'.Lsr_trap_sr_jt_range_{guest:08x}'
        if len(targets) > LINEAR_JUMP_TABLE_MAX_TARGETS:
            rules = record.get('engine_lowering', {}).get('rules', ())
            transfer_lines = balanced_jump_dispatch(
                [(((image_base+target) & 0xffffffff) | thumb, target) for target in targets],
                prefix=f'.Lsr_jt_{rva:08x}', failure=failure,
                compact='compact-dispatch-planner' in rules)
        else:
            dispatch = []
            for index, target in enumerate(targets):
                address = ((image_base+target) & 0xffffffff) | thumb
                dispatch.extend((f'movz w17, #0x{address & 0xffff:x}',
                    f'movk w17, #0x{address >> 16:x}, lsl #16', 'sub w13, w16, w17'))
                if long_function:
                    next_label = f'.Lsr_jt_next_{rva:08x}_{index:04x}'
                    dispatch.extend((f'cbnz w13, {next_label}', f'b .Lg_{target:08x}', next_label+':'))
                else:
                    dispatch.append(f'cbz w13, .Lg_{target:08x}')
            dispatch.extend((f"brk #{trap_immediate('SR_JT_RANGE', get_sr_contract())}",
                             f'.word 0x{guest:08x}') if long_function else (f'b {failure}',))
            transfer_lines = tuple(dispatch)
    else:
        return None
    bound = bind_control(
        replace(template, condition=None, register_branch=None) if boundary_branch else template,
        transfer_lines,
        skip_label=f".Lsr_cond_skip_{guest:08x}",
        elide_fallthrough=not boundary_branch,
        long_form=long_form,
    ).lines
    return _with_status_observation(record, rva, bound)


def _is_pc_load(instance: TemplateInstance, guest: int) -> bool:
    try:
        return decode_instance(instance, guest).mnemonic == 'ldr'
    except (UnsupportedEncoding, ControlUnsupported):
        return False


def _image_call_proofs(library, resolver, function, declared, entries):
    """Re-derive the emitter's image-word call targets for one owner.

    The roots are every published entry of the owner, its pads and local
    subroutines, and every product entry inside it: the same set the emitter
    used. Without a declared contract there is no proof.
    """
    from .sr_image_constants import ImageWords, fold_function
    from .sr_size_rewrites import IMAGE_WORDS_CONTRACT
    if (resolver is None or not isinstance(declared, Mapping)
            or declared.get('contract') != IMAGE_WORDS_CONTRACT):
        return {}
    key = (str(library.source), int(library.image_base), declared.get('writable_got') is True)
    words = _IMAGE_WORDS.get(key)
    if words is None:
        words = _IMAGE_WORDS[key] = ImageWords(library.source, library.image_base,
                                               writable_got=key[2])
    labels = {pc.rva for pc in function.pcs}
    roots = {rva for rva, _mode, _kind in function.entries}
    roots.update(int(row['rva']) for row in entries if isinstance(row.get('rva'), int))
    roots.update(function.catch_pads)
    roots.update(local_subroutine_targets(resolver, function))
    roots.update(noreturn_local_targets(resolver, function))
    roots.update(rva for rva in resolver.entries if rva in labels)
    *_, calls = fold_function(function, resolver, words, entries=roots, aapcs_calls=True)
    return {function.pcs[i].rva: proof for i, proof in calls.items()}


_IMAGE_WORDS: dict = {}


def _with_status_observation(record, rva, bound):
    if record.get('fp_status_liveness') == 'fp-status-observation':
        # Independently specify the observer ABI. Do not strip an arbitrary
        # prefix or trust its annotation: the complete status merge, marker
        # clear, unique skip label and original transfer must all match.
        label = f'.Lsr_fp_observe_{rva:08x}'
        bound = ('ldr w11, [x15, #12]', f'tbz w11, #0, {label}',
                 'mrs x11, fpsr', 'ldr w12, [x15, #0]',
                 'movz w13, #0x009f', 'movk w13, #0x0800, lsl #16',
                 'and w11, w11, w13', 'bic w12, w12, w13',
                 'orr w12, w12, w11', 'str w12, [x15, #0]',
                 'str wzr, [x15, #12]', label+':', *bound)
    return tuple(bound)


_W_REG = r'w(?:[0-9]|[12][0-9]|30)'
_MOVE = re.compile(rf'(movz|movn) ({_W_REG}), #(0x[0-9a-f]+|[0-9]+)(?:, lsl #(16))?')
_MOVK = re.compile(rf'movk ({_W_REG}), #(0x[0-9a-f]+|[0-9]+), lsl #16')
_ORR = re.compile(rf'orr ({_W_REG}), wzr, #(0x[0-9a-f]+|[0-9]+)')


def _constant_moves(lines):
    """Replace each straight-line W constant build with its 32-bit value.

    The range optimizer folds MOVZ/MOVK into one MOVZ, MOVN or logical ORR.
    Both forms leave the same register value; anything else stays textual.
    """
    output, at = [], 0
    while at < len(lines):
        move, orr = _MOVE.fullmatch(lines[at]), _ORR.fullmatch(lines[at])
        if move is not None:
            register = move[2]
            value = (int(move[3], 0) << int(move[4] or 0)) & 0xffffffff
            if move[1] == 'movn':
                value = ~value & 0xffffffff
            keep = _MOVK.fullmatch(lines[at+1]) if at+1 < len(lines) else None
            if keep is not None and keep[1] == register:
                value = (value & 0xffff) | (int(keep[2], 0) << 16)
                at += 1
            output.append(('constant', register, value))
        elif orr is not None and int(orr[2], 0) <= 0xffffffff:
            output.append(('constant', orr[1], int(orr[2], 0)))
        else:
            output.append(lines[at])
        at += 1
    return tuple(output)


def _expected_private_return_lines(rva, guest):
    # Independently specified activation ABI: root frame and each private
    # record must match the complete guest link (ISA bit included) and SP.
    root = f'.Lsr_local_root_return_{rva:08x}'
    scan = f'.Lsr_local_return_scan_{rva:08x}'
    next_record = f'.Lsr_local_return_next_{rva:08x}'
    fail = f'.Lsr_local_return_mismatch_{rva:08x}'
    return ('ldr w17, [x29, #16]', 'eor w17, w17, w16', 'mov x12, sp',
            f'cbnz w17, {scan}', 'eor x17, x12, x29', f'cbz x17, {root}',
            'ldr w17, [x29, #20]', 'eor w17, w17, w27', f'cbnz w17, {fail}',
            f'{root}:', 'mov sp, x29', 'ldp x29, x30, [sp], #32', 'ret',
            f'{scan}:', 'sub x17, x29, x12', f'cbz x17, {fail}', f'tbnz x17, #63, {fail}',
            'ldr w17, [x12]', 'eor w17, w17, w16', f'cbnz w17, {next_record}',
            'ldr w17, [x12, #4]', 'eor w17, w17, w27', f'cbnz w17, {next_record}',
            'ldr x17, [x12, #8]', 'add sp, x12, #16', 'br x17',
            f'{next_record}:', 'add x12, x12, #16', f'b {scan}', f'{fail}:',
            f"brk #{trap_immediate('SR_RET_MISMATCH', get_sr_contract())}", f'.word 0x{guest:08x}')


def _product_body_lines(
    body: str, record: Mapping[str, Any],
) -> tuple[str, ...]:
    """Remove only the emitter's exact continuation-entry alias preamble."""

    lines = tuple(line.strip() for line in body.splitlines() if line.strip())
    if record.get('engine_region') is not None and any(rule.startswith('native-intrinsic:')
            for rule in record.get('engine_lowering',{}).get('rules',())):
        rva=int(record['rva'])
        cold=(f'sr_region_cold_{rva:08x}:',f'.Lsr_intrinsic_{rva:08x}_scalar:')
        starts=[i for i in range(len(lines)-1) if lines[i:i+2]==cold]
        if len(starts)==1:
            return lines[starts[0]+2:]
    guest = record.get("guest_pc")
    if type(guest) is not int:
        return lines
    symbol = continuation_symbol(guest)
    alias = (f".globl {symbol}", f"{symbol}:")
    return lines[2:] if lines[:2] == alias else lines


def _shared_return_bodies(body_at, source, by_rva, size_options):
    """Read a shared-return-tail PC as the complete return its branch stands for.

    Only under the declared option; an undeclared or malformed shared body
    reads as empty, so every return and binding check rejects it.
    """
    from .sr_size_rewrites import SHARED_RETURN_RULE, expand_shared_return
    source_lines = None

    def expanded(rva: int) -> str:
        nonlocal source_lines
        body = body_at(rva)
        record = by_rva.get(rva)
        if record is None or SHARED_RETURN_RULE not in record.get('engine_lowering', {}).get('rules', ()):
            return body
        if 'shared-return-tails' not in size_options:
            return ''
        if source_lines is None:
            source_lines = tuple(line.strip() for line in source.splitlines())
        lines = tuple(line.strip() for line in body.splitlines() if line.strip())
        # A continuation entry keeps its alias label ahead of the branch.
        alias = lines[:2] if len(lines) == 3 and lines[0].startswith('.globl ') else ()
        if alias and alias[1] != alias[0][len('.globl '):] + ':':
            return ''
        full = expand_shared_return(lines[len(alias):], rva, int(record['guest_pc']), source_lines)
        return '' if full is None else '\n'.join((*alias, *full)) + '\n'

    return expanded


def _audit_transfer_rules(
    function: Any,
    records: Sequence[Mapping[str, Any]],
    source: str,
    violations: _Violations,
    *,
    product_entries: set[str] | frozenset[str] = frozenset(),
    require_product_bindings: bool = False,
    local_subroutines: frozenset[int] = frozenset(),
    tail_targets: Mapping[int, str] | None = None,
    stack_alignment: bool = False,
    private_frame: bool | None = None,
    size_options: frozenset[str] = frozenset(),
    image_calls: Mapping[int, Any] | None = None,
    noreturn_calls: frozenset[int] = frozenset(),
) -> frozenset[int]:
    private_frame = bool(local_subroutines) if private_frame is None else private_frame
    by_rva = {int(record["rva"]): record for record in records}
    source_index = _SourceControlIndex.for_function(function)
    body_at = _shared_return_bodies(_source_body_lookup(source), source, by_rva, size_options)
    verified_product_bindings: set[int] = set()
    from .sr_verify_region_cfg import regional_branch_bindings
    regional_expected = {int(record['rva']):_expected_product_control_lines(
        function,record,product_entries,local_subroutines,tail_targets, private_frame=private_frame,
        source_index=source_index, size_options=size_options)
        for record in records if record.get('transfer') == 'local'
        and record.get('engine_region',{}).get('control_flow') is True}
    regional_bindings = regional_branch_bindings(function,records,source,regional_expected,product_entries,
        scalar_lanes='vfp-scalar-lanes' in size_options)
    pop = "\n".join(CATCH_POP_LINES)
    for record in records:
        transfer = record.get("transfer")
        rva = int(record["rva"])
        if transfer not in _PRODUCT_PREFIX_TRANSFERS and transfer not in _CATCH_EXITS and transfer != "setjmp":
            continue
        body = body_at(rva)
        if require_product_bindings and transfer in _PRODUCT_PREFIX_TRANSFERS:
            expected = _expected_product_control_lines(
                function, record, product_entries, local_subroutines, tail_targets,
                stack_alignment=stack_alignment, private_frame=private_frame, source_index=source_index,
                size_options=size_options, image_calls=image_calls, noreturn_calls=noreturn_calls,
            )
            actual = _product_body_lines(body, record)
            if (expected is not None and actual != expected
                    and 'constant-construction' in record.get('engine_lowering', {}).get('rules', ())):
                actual, expected = _constant_moves(actual), _constant_moves(expected)
            if expected is None or (actual != expected and rva not in regional_bindings):
                violations.add(
                    "product_transfer_binding", function.function_id, f"rva=0x{rva:x}",
                )
            else:
                verified_product_bindings.add(rva)
        if transfer == "setjmp" and "bl sr_setjmp" not in body:
            violations.add("setjmp_binding", function.function_id, f"rva=0x{int(record['rva']):x}")
        if transfer in _CATCH_EXITS:
            lines = [line.strip() for line in body.splitlines() if line.strip()]
            exits = [index for index, line in enumerate(lines)
                     if line == "ldp x29, x30, [sp], #32" or line.startswith("b sr_fc_")]
            for index in exits:
                popped = "\n".join(lines[max(0, index - 3):index]) == pop
                if popped != bool(getattr(function, "catch_owner", False)):
                    violations.add("catch_exit", function.function_id,
                                   f"rva=0x{int(record['rva']):x}")
    for rva in function.returns:
        record = by_rva.get(rva)
        body = body_at(rva)
        from .sr_size_rewrites import TRUSTED_RETURN_RULE
        trusted = (record is not None and 'trusted-returns' in size_options and not private_frame
                   and TRUSTED_RETURN_RULE in record.get('engine_lowering', {}).get('rules', ()))
        required = (
            *(() if trusted else ("ldr w17, [x29, #16]", "eor w17, w17, w16")),
            "ldp x29, x30, [sp], #32", "ret",
        )
        check = trusted or "cbnz w17," in body or "cbz w17," in body
        expected_return = 'local_subroutine_return' if private_frame else 'return'
        valid_return = not (
            record is None or record.get("transfer") != expected_return or not check
            or any(value not in body for value in required)
        )
        if not valid_return:
            violations.add("return_binding", function.function_id, f"rva=0x{rva:x}")
        elif record is not None and require_product_bindings:
            # Return bodies are a separately audited runtime contract.  Mark
            # the binding verified so changed body bytes can be held out for
            # replay without being admitted as old F-tier evidence.
            expected = _expected_product_control_lines(
                function, record, product_entries, local_subroutines, tail_targets,
                stack_alignment=stack_alignment, private_frame=private_frame, source_index=source_index,
                size_options=size_options, image_calls=image_calls, noreturn_calls=noreturn_calls)
            if expected is None or _product_body_lines(body, record) != expected:
                violations.add('return_binding', function.function_id, f'rva=0x{rva:x}')
            else:
                verified_product_bindings.add(rva)
    for rva, status in function.tail_edges.items():
        record = by_rva.get(rva)
        body = body_at(rva)
        transfer = str(record.get("transfer", "")) if record else ""
        if (rva in getattr(function, "call_branches", ())
                and transfer in {"call", "local_call", "local_noreturn_call"}):
            # An extracted B edge can also be a proved MOV LR, PC / B
            # call idiom.  The emitter gives that call proof precedence over
            # the generic tail classification.  Require its independently
            # regenerated, exact product binding before accepting the edge.
            valid = rva in verified_product_bindings
        elif transfer == "elided":
            # A statically recorded edge can belong to an architecturally
            # never-executed condition (for example A32 condition 0xf).  The
            # qualified value template is then the semantic NOP and no product
            # transfer may be emitted.
            valid = body.strip() == "nop"
        elif transfer == "trap:SR_UNOWNED":
            valid = True
        elif status == "function_entry":
            valid = transfer in {"tail", "tail_import"} and "ldp x29, x30, [sp], #32" in body
        else:
            valid = transfer == "continuation" and "b sr_fc_" in body
        if not valid:
            violations.add("cross_function_binding", function.function_id, f"rva=0x{rva:x}")
    for rva, targets in function.jump_tables.items():
        record = by_rva.get(rva)
        body = body_at(rva)
        if require_product_bindings and record is not None:
            expected = _expected_product_control_lines(
                function, record, product_entries, local_subroutines, tail_targets,
                stack_alignment=stack_alignment, private_frame=private_frame, source_index=source_index,
                size_options=size_options, image_calls=image_calls, noreturn_calls=noreturn_calls)
            valid = expected is not None and _product_body_lines(body, record) == expected
        else:
            actual = {int(value, 16) for value in re.findall(
                r"(?:b|cbz w13,) \.Lg_([0-9a-f]{8})", body)}
            valid = actual == set(targets)
        if record is None or record.get('transfer') != 'jump_table' or not valid:
            violations.add('jump_table_binding', function.function_id, f'rva=0x{rva:x}')
    return frozenset(verified_product_bindings)


def _audit_shared_tail_owners(
    library: EmitLibrary,
    owners_by_rva: Mapping[int, set[str]],
    violations: _Violations,
) -> None:
    if library.executable_ownership is None:
        return
    with library.source.open("rb") as handle:
        elf = ELFFile(handle)
        section_addresses = {
            index: int(section["sh_addr"]) for index, section in enumerate(elf.iter_sections())
        }
    ledger = read_json(library.executable_ownership)
    expected: dict[int, set[str]] = {}
    for section in ledger.get("sections", ()):
        base = section_addresses[int(section["section_index"])]
        for region in section.get("regions", ()):
            if region.get("classification") != "proved_shared_tail":
                continue
            owners = set(map(str, region.get("owners", ())))
            start = base + int(region["offset"])
            end = start + int(region["size"])
            for rva in range(start, end, 2):
                if rva in owners_by_rva:
                    expected[rva] = owners
    for rva, owners in owners_by_rva.items():
        if len(owners) > 1 and expected.get(rva) != owners:
            violations.add("shared_tail_owners", library.name, f"rva=0x{rva:x}")


def _missing_f_tier_disposition(record: Mapping[str, Any]) -> str:
    """Classify a missing exact-PC byte record without weakening ownership."""

    return (
        "held_out_fallback"
        if record.get("ownership") == _FALLBACK_OWNERSHIP
        else "missing_required"
    )


def _relocated_tail_binding_disposition(
    product: bytes,
    qualified: Mapping[str, Any],
    record: Mapping[str, Any],
    *,
    product_binding_verified: bool,
) -> bool:
    """Hold out a stale F-tier prefix when an optimized tail moved in the body.

    A prior F-tier ledger can point at the function-entry NOP for a tail PC
    after an instruction fold changes the tail's host offset.  The verifier
    has already checked the source transfer and reassembled object bytes, so
    this is provenance-only disposition; it never promotes the PC.
    """
    if record.get("transfer") != "tail" or not product_binding_verified:
        return False
    try:
        expected = bytes.fromhex(str(qualified["qualified_bytes"]))
        prefix = bytes.fromhex(str(qualified["binding_prefix_bytes"]))
        prefix_mask = bytes.fromhex(str(qualified["binding_prefix_mask"]))
    except (KeyError, ValueError):
        return False
    if expected != prefix or prefix_mask != b"\xff" * len(prefix):
        return False
    # AArch64 NOP is the only entry-padding template accepted here.  The
    # tail's actual ldp/b binding is validated independently above.
    return expected == b"\x1f\x20\x03\xd5" and len(product) >= 8


def _verified_return_rewrite_disposition(
    record: Mapping[str, Any], *, product_binding_verified: bool,
) -> bool:
    """Hold out a return body whose independently checked binding was rebuilt.

    Return templates carry runtime stack/link checks.  Their source and object
    binding is audited separately, so a changed body is provenance-only until
    replay requalifies the owning function.
    """
    return record.get("transfer") == "return" and product_binding_verified


def _verified_pc_load_rewrite_disposition(pc: Any, *, product_binding_verified: bool) -> bool:
    """Hold out changed LDR-to-PC bytes only after full binding verification."""
    return product_binding_verified and _is_pc_load_encoding(pc.isa, pc.encoding, pc.it_cond)


@lru_cache(maxsize=65536)
def _is_pc_load_encoding(isa: str, encoding: bytes, it_cond: str | None) -> bool:
    """This classification depends on opcode and IT context, not the guest address."""
    try:
        decoded = decode_instance(TemplateInstance(isa, encoding, it_cond, {}), 0)
    except (UnsupportedEncoding, ControlUnsupported):
        return False
    return (decoded.mnemonic == 'ldr' and decoded.control is not None
            and len(decoded.operands) == 2 and decoded.operands[0] == Reg(15)
            and isinstance(decoded.operands[1], Mem))


class _ExactPcLedger:
    """Exact-PC promotion state; only shared-tail PCs keep per-record data."""

    def __init__(self, resolver: _Resolver, functions_by_id: Mapping[str, Any]) -> None:
        self._resolver = resolver
        self._functions = functions_by_id
        self._private = 0
        self._shared_guest_pc: dict[tuple[int, str, int], int] = {}
        self.shared_owners: dict[tuple[int, str, int], set[str]] = defaultdict(set)
        self.shared_rva_owners: dict[int, set[str]] = defaultdict(set)
        self.published = 0

    def is_shared(self, rva: int) -> bool:
        return len(self._resolver.owners.get(rva, ())) > 1

    def observe(self, function_id: str, record: Mapping[str, Any]) -> None:
        rva = int(record["rva"])
        if not self.is_shared(rva):
            self._private += 1
            return
        key = (rva, str(record["isa"]), int(record["size"]))
        self.shared_owners[key].add(function_id)
        self._shared_guest_pc.setdefault(key, int(record["guest_pc"]))
        if function_id in self._functions:
            self.shared_rva_owners[rva].add(function_id)

    @property
    def denominator(self) -> int:
        return self._private + len(self.shared_owners)

    def exact_records(
        self,
        library: str,
        map_records: Iterable[Mapping[str, Any]],
        promotable_functions: set[str],
    ) -> Iterator[dict[str, Any]]:
        """Publish an exact PC only when all of its function owners are S-tier."""

        for record in map_records:
            rva = int(record["rva"])
            function_id = str(record["function"])
            if self.is_shared(rva) or function_id not in promotable_functions:
                continue
            self.published += 1
            yield _exact_pc_record(
                library, rva, str(record["isa"]), int(record["size"]),
                int(record["guest_pc"]), [function_id],
            )
        for key in sorted(self.shared_owners):
            owners = self.shared_owners[key]
            if owners <= promotable_functions:
                self.published += 1
                yield _exact_pc_record(
                    library, *key, self._shared_guest_pc[key], sorted(owners),
                )


def _exact_pc_record(
    library: str, rva: int, isa: str, size: int, guest_pc: int, owners: list[str],
) -> dict[str, Any]:
    return {
        "schema_version": SR_STRUCTURAL_SCHEMA_VERSION,
        "tier": "S",
        "library": library,
        "rva": rva,
        "guest_pc": guest_pc,
        "isa": isa,
        "size": size,
        "owners": owners,
        "structural_status": "PASS",
    }


def _load_f_tier(path: Path, library: str) -> dict[int, dict[str, Any]]:
    if not path.is_file():
        raise InputError("SR_B2_F_TIER: artifact is missing")
    records: dict[int, dict[str, Any]] = {}
    shared: dict[Any, Any] = {}
    instances: dict[tuple[Any, Any, Any], dict[str, Any]] = {}
    for record in read_published_jsonl(path):
        if record.get("library") != library:
            continue
        instance = record.get("instance")
        if not isinstance(instance, dict):
            raise InputError("SR_B2_F_TIER: instance binding is invalid")
        key = record.get("rva")
        instance_key = (instance.get("isa"), instance.get("encoding"), instance.get("it_cond"))
        if (
            type(key) is not int
            or key in records
            or not all(isinstance(instance_key[index], str) for index in (0, 1))
        ):
            raise InputError("SR_B2_F_TIER: instance key is invalid")
        encoded_fields = (
            "qualified_bytes", "byte_mask", "binding_prefix_bytes", "binding_prefix_mask",
        )
        decoded = []
        try:
            for field in encoded_fields:
                value = record.get(field)
                if not isinstance(value, str):
                    raise ValueError
                decoded.append(bytes.fromhex(value))
        except ValueError as failure:
            raise InputError("SR_B2_F_TIER: qualified byte evidence is invalid") from failure
        if len(decoded[0]) != len(decoded[1]) or len(decoded[2]) != len(decoded[3]):
            raise InputError("SR_B2_F_TIER: qualified byte masks are invalid")
        text_hash = record.get("template_hash")
        if not isinstance(text_hash, str) or len(text_hash) != 64:
            raise InputError("SR_B2_F_TIER: template hash is invalid")
        try:
            template_hash = int(text_hash, 16)
        except ValueError as failure:
            raise InputError("SR_B2_F_TIER: template hash is invalid") from failure
        if _template_hash_text(template_hash) != text_hash:
            raise InputError("SR_B2_F_TIER: template hash is invalid")
        slim = {
            "instance": instances.setdefault(instance_key, {
                "isa": instance_key[0], "encoding": instance_key[1], "it_cond": instance_key[2],
            }),
            "template_hash": shared.setdefault(template_hash, template_hash),
        }
        for field in encoded_fields:
            value = record[field]
            slim[field] = shared.setdefault(value, value)
        records[key] = slim
    return records


def _template_hash_text(value: Any) -> Any:
    return format(value, "064x") if type(value) is int else value


def _qualified_bytes_match(
    product: bytes, qualified: Mapping[str, Any], map_record: Mapping[str, Any],
    *, catch_owner: bool = False, product_binding_verified: bool = False,
    fp_status_batch_verified: bool = False,
) -> bool:
    try:
        expected = bytes.fromhex(str(qualified["qualified_bytes"]))
        mask = bytes.fromhex(str(qualified["byte_mask"]))
    except (KeyError, ValueError):
        return False
    if _template_hash_text(qualified.get("template_hash")) != map_record.get("template_hash"):
        return False
    if 'fp_status_batch' in map_record:
        if not fp_status_batch_verified:
            return False
        product = normalize_status_bytes(product, map_record['fp_status_batch'])
        if product is None:
            return False
        # A transformed scalar range must match the complete A9 body. Control
        # binding prefix exceptions cannot qualify a partial FP proof.
        return product == expected and mask == b'\xff' * len(expected)
    if len(product) == len(expected) and len(mask) == len(expected) and all(
        (actual & selected) == (wanted & selected)
        for actual, wanted, selected in zip(product, expected, mask, strict=True)
    ):
        return True
    prefix_transfers = {"return", "tail_import", "jump_table", "setjmp"}
    if catch_owner:
        # Catch exits unlink the record inside the transfer binding, which
        # _audit_transfer_rules checks line by line.
        prefix_transfers |= {"dispatch_jump", "continuation"}
    if product_binding_verified:
        prefix_transfers |= _PRODUCT_PREFIX_TRANSFERS
    if map_record.get("transfer") not in prefix_transfers:
        return False
    try:
        prefix = bytes.fromhex(str(qualified["binding_prefix_bytes"]))
        prefix_mask = bytes.fromhex(str(qualified["binding_prefix_mask"]))
    except (KeyError, ValueError):
        return False
    return (
        len(prefix) == len(prefix_mask)
        and len(product) >= len(prefix)
        and all(
            (actual & selected) == (wanted & selected)
            for actual, wanted, selected in zip(
                product[:len(prefix)], prefix, prefix_mask, strict=True,
            )
        )
    )

"""SR-B1 function emitter.

One AArch64 assembly file per guest function.  Every guest instruction PC of a
function packet becomes a ``.Lg_<rva>`` label followed by its instance
template; control instances are the SR-A8 value part followed by a transfer
bound here from packet facts:

* direct branch inside the function      -> ``b .Lg_<target>``
* proved AAPCS tail to a function entry  -> restore frame, ``b sr_f_<target>``
* any other cross-function direct branch -> continuation ``b sr_fc_<target>``
  (the target runs under the current host frame, so a shared epilogue
  fragment's return is checked against this activation's expected return)
* direct call                            -> ``bl sr_f_<target>`` / ``bl sr_thunk_<import>``
* proved owner-local subroutine call     -> private return record and local branch;
  a restored guest stack can return through an active local call or the owner
* register call or ``mov lr, pc`` idiom  -> ``bl sr_dispatch_call``
* recognized return                      -> expected-return check, restore frame, ``ret``
* recovered jump table                   -> flag-free exact membership dispatch
  (balanced for large tables), miss ``SR_JT_RANGE``
* libgcc core-register restore           -> ``b sr_resume``
* other register jump                    -> return if it matches this activation's
  saved guest return, otherwise restore frame and ``b sr_dispatch_jump``
* call to a ``returns_twice`` import      -> ``bl sr_setjmp``; the return PC
  becomes a landing pad of the caller

SR-C4: a function that owns landing pads (from its LSDA, or the return PC of
a ``sigsetjmp`` call) is a *catch owner*.  Its entry stubs register a host
catch record (``struct sr_shadow_record``, 48 bytes directly below the frame
record) on the thread's shadow stack, every frame exit unlinks it first, and
a per-function pad table maps each interworking pad target to its ``.Lg_``
label.  ``sr_resume`` restores ``sp``/``x29`` from the record and branches to
the pad.  Functions without pads are emitted exactly as before.

Nothing is special-cased per function or per PC; every rule reads packet
facts.  The emitter never consults Capstone detail fields for control; values
come from ``sr_decode`` (AD-1).
"""

from __future__ import annotations

import gc
import hashlib
import heapq
import json
import multiprocessing
import os
import re
import time
from collections import Counter, defaultdict
from collections.abc import Callable, Iterable, Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from types import SimpleNamespace
from typing import Any, Final

from .errors import InputError, ToolchainError
from .io import sha256_files, stable_digest, write_json
from .sr_code_coverage import loaded_constants, untranslated_code
from .sr_assembly import (
    _assemble_all,
    _attach_owner_host_ranges,
    _strip_map_objects,
    _write_jsonl_gz,
)
from .sr_compact_index import publish_compact_index
from .sr_contract import get_sr_contract, validate_sr_contract
from .sr_decode import Decoded
from .sr_eh import pad_records
from .sr_emission_options import EmissionOptions
from .sr_emitter import Emitted, FunctionEmitter, progress_due
from .sr_guest_optimizations import (
    COMPARE_FORWARD_RULE,
    DEAD_WRITE_RULE,
    FPSCR_FLAG_RULE,
    STACK_RULE,
)
from .sr_map_records import MapRecords, OwnerRecords, _share_record_values
from .sr_private_frames import PRIVATE_CALL_FRAME_POLICY, local_subroutine_targets, noreturn_local_targets
from .sr_program import (
    EmitLibrary,
    _Function,
    _Resolver,
    _prepare_decodes,
    attach_landing_pads,
    continuation_symbol,
    entry_symbol,
    load_census_templates,
    load_library_functions,
)
from .sr_range_optimizer import (
    legacy_optimizer_keywords,
    require_range_optimizer_version,
)
from .sr_size_rewrites import IMAGE_WORDS_CONTRACT, SIZE_RULES
from .sr_symbolizer import build_function_table, write_symbolizer_artifact
from .sr_template_core import TemplateRegistry
from .sr_template_lint import TemplateLinter
from .sr_templates_ctl import register_residual_generators


SR_EMIT_SCHEMA_VERSION: Final = 1


def _progress(
    callback: Callable[[Mapping[str, Any]], object] | None,
    *,
    started: float,
    stage: str,
    phase: str,
    progress: float,
    completed: int = 0,
    total: int = 0,
    cpus_active: int = 1,
    cpus_total: int = 1,
) -> None:
    if callback is None:
        return
    elapsed = time.monotonic() - started
    eta = elapsed * (100.0 - progress) / progress if progress > 0 else 0.0
    callback({
        "stage": stage,
        "phase": phase,
        "progress": progress,
        "uptime": elapsed,
        "eta": max(0.0, eta),
        "items_completed": completed,
        "items_total": total,
        "cpus_active": cpus_active,
        "cpus_total": max(1, cpus_total),
    })


class _Reporter:
    """Report one stage's phases to an optional callback."""

    def __init__(self, callback, stage):
        self.callback, self.stage, self.started = callback, stage, time.monotonic()

    def __call__(self, phase: str, progress: float, **counts: int) -> None:
        _progress(self.callback, started=self.started, stage=self.stage, phase=phase,
                  progress=progress, **counts)


def _referenced_imports(text: str) -> list[str]:
    return [line.split()[-1] for line in text.splitlines()
            if "sr_thunk_" in line and line.lstrip().startswith(("bl ", "b "))]


def product_registry() -> TemplateRegistry:
    from .sr_templates_fp import register_fp_generators
    from .sr_templates_int import register_integer_generators
    from .sr_templates_mem import register_memory_generators

    registry = TemplateRegistry()
    register_integer_generators(registry)
    register_memory_generators(registry)
    register_fp_generators(registry)
    register_residual_generators(registry)
    return registry


_B4_TOP_SHAPES: Final = frozenset({
    "ldr_rn_imm", "mov_reg", "add_imm", "str_rn_imm",
    "ldr_literal_pc_imm",
})


def _range_optimizer_summary(
    records: Sequence[Mapping[str, Any]], version: str,
) -> dict[str, Any]:
    """Aggregate SR-B4 by exact guest PC, never by duplicated owner copy."""

    # Exact PC -> (first owner's instruction, every owner's peephole); rows
    # themselves are not retained.
    exact: dict[int, tuple[str, list[Mapping[str, Any]]]] = {}
    pc_copies_rewritten = 0
    rewritten_functions: set[str] = set()
    for record in records:
        item = record.get("peephole")
        if not isinstance(item, Mapping):
            raise InputError("SR_B4_REPORT: an emitted range has no peephole disposition")
        if item.get("rewritten") is True:
            pc_copies_rewritten += 1
            rewritten_functions.add(str(record["function"]))
        rva = int(record["rva"])
        if rva in exact:
            exact[rva][1].append(item)
        else:
            exact[rva] = str(record.get("instruction", "unknown")), [item]

    rewrite_identity_fields = (
        "version", "rewritten", "rules", "shape", "pc_derived_immediates",
    )
    for _family, owners in exact.values():
        first = owners[0]
        if any(
            any(owner.get(field) != first.get(field)
                for field in rewrite_identity_fields)
            for owner in owners[1:]
        ):
            raise InputError("SR_B4_REPORT: shared owners have different rewrites")

    rules: Counter[str] = Counter()
    families: Counter[str] = Counter()
    shapes: dict[str, Counter[str]] = defaultdict(Counter)
    rewritten_exact = 0
    pc_derived = 0
    before = after = 0
    top_before = top_after = top_pcs = 0
    for family, owners in exact.values():
        item = owners[0]
        # A shared control PC can bind different function-local exits while
        # retaining the same instruction-template identity.  B4 never rewrites
        # control ranges.  Count the longest owner conservatively for an exact
        # PC instead of pretending those function tails have equal size.
        old = max(int(owner["instructions_before"]) for owner in owners)
        new = max(int(owner["instructions_after"]) for owner in owners)
        shape = str(item["shape"])
        changed = item.get("rewritten") is True
        before += old
        after += new
        families[family] += 1
        shape_counts = shapes.setdefault(shape, Counter())
        shape_counts["exact_pcs"] += 1
        shape_counts["instructions_before"] += old
        shape_counts["instructions_after"] += new
        if changed:
            rewritten_exact += 1
            shape_counts["rewritten_exact_pcs"] += 1
        if item.get("pc_derived_immediates"):
            pc_derived += 1
        for rule in item.get("rules", ()):
            rules[str(rule)] += 1
        if shape in _B4_TOP_SHAPES:
            top_pcs += 1
            top_before += old
            top_after += new

    shape_report = {}
    for name, values in sorted(shapes.items()):
        count = values["exact_pcs"]
        shape_report[name] = {
            **dict(values),
            "average_before": values["instructions_before"] / count,
            "average_after": values["instructions_after"] / count,
        }
    top_average = top_after / top_pcs if top_pcs else 0.0
    return {
        "schema_version": 1,
        "version": version,
        "range_scope": "one_guest_instruction",
        "promotion": {
            "exact_pcs": rewritten_exact,
            "exact_pc_denominator": len(exact),
            "pc_copies": pc_copies_rewritten,
            "pc_copy_denominator": len(records),
            "functions": len(rewritten_functions),
        },
        "instructions": {
            "before": before,
            "after": after,
            "saved": before - after,
            "average_before": before / len(exact) if exact else 0.0,
            "average_after": after / len(exact) if exact else 0.0,
        },
        "rules_exact_pcs": dict(sorted(rules.items())),
        "families_exact_pcs": dict(sorted(families.items())),
        "shapes": shape_report,
        "pc_derived_immediate_exact_pcs": pc_derived,
        "top_five_gate": {
            "decision": "PASS" if top_pcs and top_average <= 2.0 else "FAIL",
            "exact_pcs": top_pcs,
            "instructions_before": top_before,
            "instructions_after": top_after,
            "average_before": top_before / top_pcs if top_pcs else 0.0,
            "average_after": top_average,
            "maximum_average": 2.0,
        },
    }


# --------------------------------------------------------------------------
# Library driver
# --------------------------------------------------------------------------


_EMISSION_WORKER_CONTEXT = None
_DISCOVERY_WORKER_CONTEXT = None
# A forked emitter copies every inherited page its chunks touch (refcounts,
# allocator reuse), so a long-lived worker grows toward the parent's heap.
# Recycling after a few chunks returns those copies; output is merged by
# ordinal, so it does not depend on which process emitted a chunk.
_EMISSION_WORKER_TASKS = 8


def _function_chunks(functions, workers):
    count = min(len(functions), workers * 64)
    chunks = [[] for _ in range(count)]
    loads = [(0, index) for index in range(count)]
    for function in sorted(functions, key=lambda item: (-len(item.pcs), item.ordinal)):
        weight, index = loads[0]
        chunks[index].append(function.ordinal)
        heapq.heapreplace(loads, (weight + len(function.pcs), index))
    return chunks


def _discover_function_chunk(ordinals):
    resolver, census, registry, contract, linter = _DISCOVERY_WORKER_CONTEXT
    resolver.extra_entries.clear()
    resolver.continuations.clear()
    catch_pads = {}
    for ordinal in ordinals:
        function = resolver.functions[ordinal]
        FunctionEmitter(resolver, function, census, registry, contract,
                         template_linter=linter, discover_only=True).discover()
        catch_pads[ordinal] = function.catch_pads
    return dict(resolver.extra_entries), dict(resolver.continuations), catch_pads


def _discover_functions(resolver, census, registry, contract, linter, workers, progress):
    """Merge independent entry, continuation and catch facts before freezing frames."""
    global _DISCOVERY_WORKER_CONTEXT
    functions = resolver.functions
    if workers == 1 or len(functions) < 2:
        for completed, function in enumerate(functions, 1):
            FunctionEmitter(resolver, function, census, registry, contract,
                             template_linter=linter, discover_only=True).discover()
            progress(completed, 1)
        return
    if _DISCOVERY_WORKER_CONTEXT is not None:
        raise InputError("SR_EMIT_WORKERS: concurrent discovery in one process is unsupported")
    workers = min(workers, len(functions))
    chunks = _function_chunks(functions, workers)
    _DISCOVERY_WORKER_CONTEXT = resolver, census, registry, contract, linter
    gc.freeze()
    try:
        completed = 0
        with multiprocessing.get_context("fork").Pool(workers) as pool:
            for entries, continuations, catch_pads in pool.imap(_discover_function_chunk, chunks):
                for owner, rvas in entries.items():
                    resolver.extra_entries[owner].update(rvas)
                for owner, rvas in continuations.items():
                    resolver.continuations[owner].update(rvas)
                for ordinal, pads in catch_pads.items():
                    resolver.functions[ordinal].catch_pads.update(pads)
                completed += len(catch_pads)
                progress(completed, workers)
    finally:
        _DISCOVERY_WORKER_CONTEXT = None
        gc.unfreeze()


def _emission_discovery_state(resolver):
    return ({key: set(value) for key, value in resolver.extra_entries.items()},
            {key: set(value) for key, value in resolver.continuations.items()},
            {function.ordinal: dict(function.catch_pads) for function in resolver.functions})


def _emit_function_chunk(ordinals):
    resolver, census, registry, contract, options, linter, snapshot, function_dir = _EMISSION_WORKER_CONTEXT
    result = []
    for ordinal in ordinals:
        item = FunctionEmitter(resolver, resolver.functions[ordinal], census,
                                registry, contract, template_linter=linter, **options).emit()
        if function_dir is not None:
            # The worker publishes its own source; the parent never holds or
            # unpickles the library's assembly text (the largest result).
            (function_dir / f"{item.symbol}.s").write_text(item.text, encoding="utf-8")
            item.imports = tuple(_referenced_imports(item.text))
            item.text = ""
        result.append((ordinal, item))
    if _emission_discovery_state(resolver) != snapshot:
        raise InputError('SR_EMIT_FIXPOINT: worker changed the frozen discovery state')
    return result


def _compact_records(item, shared, schemas):
    """Keep a finished owner's records with shared values in compact form."""
    if not isinstance(item.records, OwnerRecords):
        _share_record_values(item.records, shared)
        item.records = OwnerRecords(item.records, schemas)
    return item


def _emit_parallel(resolver, census, registry, contract, *, options, linter, workers, progress,
                   function_dir=None, functions=None, on_emitted=None):
    """Fork only after discovery; balance by PC count and merge by source order.

    With ``function_dir`` workers write each function's source themselves and
    return it cleared (see ``Emitted.imports``). ``on_emitted(function, item)``
    sees each result in the parent as it arrives, before compaction.
    """
    global _EMISSION_WORKER_CONTEXT
    if _EMISSION_WORKER_CONTEXT is not None:
        raise InputError('SR_EMIT_WORKERS: concurrent library emission in one process is unsupported')
    if functions is None:
        functions = resolver.functions
    workers = min(workers, len(functions))
    # Many small chunks bound tail imbalance and the output each worker holds
    # and pickles at once; the resolver and census are inherited, never sent.
    chunks = _function_chunks(functions, workers)
    snapshot = _emission_discovery_state(resolver)
    _EMISSION_WORKER_CONTEXT = (resolver, census, registry, contract, options, linter, snapshot,
                                function_dir)
    pool = None
    # Frozen objects are skipped by the workers' collector, so it never
    # writes to (and copy-on-write duplicates) the inherited heap.
    gc.freeze()
    try:
        # Replacement workers fork after the parent has allocated results;
        # freezing in the child keeps its collector off those inherited objects.
        pool = multiprocessing.get_context('fork').Pool(
            workers, initializer=gc.freeze, maxtasksperchild=_EMISSION_WORKER_TASKS)
        progress(0, len(functions), workers)
        results = {}
        shared, schemas = {}, {}
        for chunk in pool.imap_unordered(_emit_function_chunk, chunks, chunksize=1):
            for ordinal, item in chunk:
                if ordinal in results:
                    raise InputError('SR_EMIT_WORKERS: duplicate result')
                if on_emitted is not None:
                    on_emitted(resolver.functions[ordinal], item)
                results[ordinal] = _compact_records(item, shared, schemas)
            progress(len(results), len(functions), workers)
        pool.close()
        pool.join()
        if set(results) != {function.ordinal for function in functions}:
            raise InputError('SR_EMIT_WORKERS: incomplete result set')
        return [results[function.ordinal] for function in functions]
    except BaseException:
        if pool is not None:
            pool.terminate()
            pool.join()
        raise
    finally:
        _EMISSION_WORKER_CONTEXT = None
        gc.unfreeze()


def _prepare_emission_flags(resolver, guest_flag_boundary, load_workers, report, *,
                            liveness='apsr'):
    """APSR.NZCV liveness under the declared boundary; FPSCR.NZCV or the
    caller-saved core registers under AAPCS."""
    library, functions = resolver.library, resolver.functions
    total_functions = len(functions)
    from .sr_guest_flags import (APSR_DOMAIN, BOUNDARIES, FPSCR_CONTRACT, FPSCR_DOMAIN,
                                 boundary_review, flag_helper_entries, library_flag_liveness,
                                 prepare_library_flag_analysis)
    from .sr_guest_registers import CONTRACT as REGISTER_CONTRACT, REGISTER_DOMAIN
    domain, contract, name = {
        'apsr': (APSR_DOMAIN, BOUNDARIES.get(guest_flag_boundary), 'guest NZCV'),
        'fpscr': (FPSCR_DOMAIN, FPSCR_CONTRACT, 'FPSCR NZCV'),
        'registers': (REGISTER_DOMAIN, REGISTER_CONTRACT, 'core register'),
    }[liveness]
    apsr = liveness == 'apsr'
    report(phase=f'{name} decode', progress=19.0, total=total_functions,
           cpus_active=load_workers, cpus_total=load_workers)
    # Both kinds of local call target are entered with every guest flag live.
    local_of = lambda function: (local_subroutine_targets(resolver, function)
                                 | noreturn_local_targets(resolver, function))
    flag_decoded = {
        function.ordinal: [pc.decoded if isinstance(pc.decoded, Decoded) else None
                           for pc in function.pcs]
        for function in functions
    }
    flag_analysis = prepare_library_flag_analysis(
        functions, resolver, flag_decoded, local_subroutines_of=local_of,
        domain=domain)
    report(phase=f'{name} liveness', progress=19.1, total=total_functions,
           cpus_active=load_workers, cpus_total=load_workers)
    flag_summaries, flag_results, flag_rounds = library_flag_liveness(
        functions, resolver, local_subroutines_of=local_of,
        # RTABI compare helpers return APSR flags; none returns FPSCR flags.
        flag_helpers=(flag_helper_entries(library.source, library.image_base)
                      if apsr else frozenset()),
        boundary=guest_flag_boundary if apsr else 'aapcs', decoded=flag_decoded,
        workers=load_workers, prepared_analysis=flag_analysis,
        progress=lambda completed, total: report(
            phase=f'{name} liveness', progress=19.1, completed=completed,
            total=total, cpus_active=load_workers, cpus_total=load_workers))
    findings = []
    if apsr:
        report(phase='guest NZCV boundary review', progress=19.2,
               total=total_functions, cpus_active=load_workers,
               cpus_total=load_workers)
        findings = boundary_review(
            functions, resolver, flag_summaries, decoded=flag_decoded,
            local_subroutines_of=local_of, boundary=guest_flag_boundary,
            workers=load_workers, prepared_analysis=flag_analysis,
            progress=lambda completed, total, active, capacity: report(phase='guest NZCV boundary review', progress=19.2,
                completed=completed, total=total, cpus_active=active,
                cpus_total=capacity))
    del flag_decoded, flag_analysis
    flags = {ordinal: (result.live_in, result.live_out)
             for ordinal, result in flag_results.items()}
    by_ordinal = {function.ordinal: function for function in functions}
    entry_rvas = {rva for function in functions for rva, _mode, _kind in function.entries}
    entry_rvas.update(rva for rows in resolver.extra_entries.values() for rva in rows)
    # Every entry's needs, zero included: the oracle compares unknown
    # targets as public interfaces.
    guest_flag_summary = {
        'contract': contract, 'rounds': flag_rounds,
        'live_entries': {f'0x{resolver.guest(rva):08x}': flag_summaries.entry_live.get(rva, 0)
                         for rva in sorted(entry_rvas)},
        'live_returns': {by_ordinal[ordinal].function_id: mask
                         for ordinal, mask in sorted(flag_summaries.return_live.items()) if mask},
    }
    if not apsr:
        return flags, guest_flag_summary, findings
    guest_flag_summary |= {
        'boundary_review': {
            'report': 'guest-flag-boundaries.json',
            'functions': len({row['function'] for row in findings}),
            'findings': dict(sorted(Counter(row['kind'] for row in findings).items())),
        },
    }
    return flags, guest_flag_summary, findings


def _carry_over_sampled(function, percent):
    """A fixed ``percent`` share of owners, by function id."""
    digest = hashlib.sha256(str(function.function_id).encode()).digest()
    return int.from_bytes(digest[:4], 'little') % 100 < percent


def _cross_pc_store_pairs(text, counters, records):
    from .sr_size_rewrites import cross_pc_store_pairs_may_change
    return cross_pc_store_pairs_may_change(text, counters)


_THUMB_COVERAGE_TEXT = re.compile(
    r'^\s*(?:brk #1|stlxr w16, x5, \[x12\])\s*$', re.MULTILINE)


def _thumb_coverage(text, counters, records):
    """Whether the Thumb IT, integer and exclusive forms can change an emission.

    New decodes change the analyses of any Thumb function. An A32 function
    changes only where SDIV or UDIV trapped (``brk #1``) or where STREXD
    stored the wrong high word.
    """
    return (any(record['isa'] != 'A32' for record in records)
            or _THUMB_COVERAGE_TEXT.search(text) is not None)


# Translator changes a carry-over may name: each predicate tells, from a
# function's earlier emission, whether the change can alter it.
CARRY_OVER_CHANGES = {'cross-pc-store-pairs-first': _cross_pc_store_pairs,
                      'thumb-it-integer-exclusives': _thumb_coverage}


def _library_entries(resolver, functions):
    """Every address other code can enter, with the symbol that defines it."""
    entries = []
    for function in functions:
        for rva, mode, kind in function.entries:
            entries.append({"guest": resolver.guest(rva), "rva": rva, "mode": mode,
                            "kind": kind, "symbol": entry_symbol(resolver.guest(rva)),
                            "function": function.function_id})
        for rva in sorted(resolver.extra_entries.get(function.ordinal, ())):
            if rva in resolver.entries:
                continue
            entries.append({"guest": resolver.guest(rva), "rva": rva,
                            "mode": "arm" if resolver.pc_isa[rva] == "A32" else "thumb",
                            "kind": "call_target_entry",
                            "symbol": entry_symbol(resolver.guest(rva)),
                            "function": function.function_id})
        for rva in sorted(resolver.continuations.get(function.ordinal, ())):
            entries.append({"guest": resolver.guest(rva), "rva": rva,
                            "mode": "arm" if resolver.pc_isa[rva] == "A32" else "thumb",
                            "kind": "continuation",
                            "symbol": continuation_symbol(resolver.guest(rva)),
                            "function": function.function_id})
    entries.sort(key=lambda item: (item["guest"], item["kind"]))
    return entries


def _assemble_library(library_dir, sources, owners, *, assembler, workers, worker_count,
                      keep_map, report):
    """Assemble every owner and bind its map records to host ranges."""
    function_dir = library_dir / "functions"
    stripped_maps = 0
    assembly = _assemble_all(
        sources,
        assembler=assembler,
        workers=workers,
        keep_map=keep_map,
        progress_callback=lambda completed, total: report(phase="assemble",
            progress=50.0 + 35.0 * completed / max(1, total),
            completed=completed,
            total=total,
            cpus_active=worker_count,
            cpus_total=worker_count,
        ) if progress_due(completed, total) else None,
    )
    if not assembly["failures"]:
        _attach_owner_host_ranges(
            function_dir,
            owners,
            object_maps=assembly.pop("object_maps"),
            progress_callback=lambda completed, total: report(phase="map",
                progress=85.0 + 5.0 * completed / max(1, total),
                completed=completed,
                total=total,
            ) if progress_due(completed, total) else None,
        )
        if not keep_map:
            unstripped = assembly["unstripped"]
            stripped_maps = len(sources) - len(unstripped) + _strip_map_objects(
                unstripped, workers=worker_count,
                progress_callback=lambda completed, total: report(phase="strip fallback instruction maps",
                    progress=90.0 + 5.0 * completed / max(1, total),
                    completed=completed, total=total,
                ) if progress_due(completed, total) else None,
            )
    else:
        # Stop at the assembler gate. Unbound host ranges are a result of
        # this failure, not a separate map defect. Preserve every error
        # before any function-table generation can obscure the cause.
        write_json(library_dir / 'assembly-failures.json', {
            'decision': 'FAIL', 'library': library_dir.name,
            'assembled': assembly['assembled'],
            'failures': assembly['failures'],
        })
        first = assembly['failures'][0]
        raise ToolchainError(
            f"SR_EMIT_ASSEMBLY: {len(assembly['failures'])} failed; "
            f"{first['source']}: {first['error']}"
        )
    return assembly, stripped_maps


def _guest_optimization_facts(library, library_dir, resolver, policy, emission_cache,
                              previous_cache, *, workers, report):
    """Library facts the enabled source rewrites consume, and their summaries."""
    functions, total_functions = resolver.functions, len(resolver.functions)
    guest_optimizations = frozenset(policy.guest_optimizations)
    guest_facts, summaries = None, {}
    if 'flag-liveness' in guest_optimizations:
        flag_started = time.monotonic()
        flags = emission_cache.restore_flags(functions) if emission_cache is not None else None
        if flags is None and previous_cache is not None:
            # Carry-over changes never touch the flag analyses.
            flags = previous_cache.restore_flags(functions)
        flag_cache_result = "hit"
        if flags is None:
            flags = _prepare_emission_flags(
                resolver, policy.guest_flag_boundary, workers, report)
            flag_cache_result = "disabled"
            if emission_cache is not None:
                publication = emission_cache.publish_flags(functions, *flags)
                flag_cache_result = f"miss, {publication}"
        if emission_cache is not None:
            report(phase=f"guest NZCV analysis cache: {flag_cache_result} "
                         f"({time.monotonic() - flag_started:.2f}s)", progress=19.2,
                   completed=total_functions, total=total_functions)
        masks, guest_flag_summary, findings = flags
        summaries['flags'] = guest_flag_summary
        guest_facts = {'functions': {ordinal: {'flags': pair} for ordinal, pair in masks.items()}}
        write_json(library_dir / 'guest-flag-boundaries.json', {
            'schema': 'armport_sr_guest_flag_boundaries_v1', 'library': library.name,
            'contract': guest_flag_summary['contract'], 'findings': findings})
    # AAPCS liveness of FPSCR.NZCV and of the caller-saved core registers.
    for option, liveness, key, analysis, limit in (
            ('fpscr-flag-liveness', 'fpscr', 'fpscr_flags', 'guest-fpscr-nzcv-v1', 15),
            ('register-liveness', 'registers', 'registers', 'guest-core-registers-v1', 0x1F)):
        if option not in guest_optimizations:
            continue
        flag_started = time.monotonic()
        flags = (emission_cache.restore_flags(functions, analysis, limit=limit)
                 if emission_cache is not None else None)
        if flags is None and previous_cache is not None:
            flags = previous_cache.restore_flags(functions, analysis, limit=limit)
        flag_cache_result = "hit"
        if flags is None:
            flags = _prepare_emission_flags(resolver, None, workers, report, liveness=liveness)
            flag_cache_result = "disabled"
            if emission_cache is not None:
                publication = emission_cache.publish_flags(functions, *flags, analysis)
                flag_cache_result = f"miss, {publication}"
        if emission_cache is not None:
            report(phase=f"{liveness} liveness cache: {flag_cache_result} "
                         f"({time.monotonic() - flag_started:.2f}s)", progress=19.3,
                   completed=total_functions, total=total_functions)
        masks, summaries[key], _findings = flags
        for ordinal, pair in masks.items():
            guest_facts['functions'][ordinal][key] = pair

    if 'image-constants' in guest_optimizations:
        guest_facts = {**(guest_facts or {}), 'patch_safe_image_constants': True}
    if 'stack-alignment' in guest_optimizations:
        guest_facts = {**(guest_facts or {}), 'stack_alignment': True}
    if 'dead-guest-writes' in guest_optimizations:
        guest_facts = {**(guest_facts or {}), 'dead_writes': True}
    if 'reentrant-regions' in guest_optimizations:
        guest_facts = {**(guest_facts or {}), 'reentrant_regions': True}
    if 'pair-block-transfers' in guest_optimizations:
        guest_facts = {**(guest_facts or {}), 'pair_block_transfers': True}
    size_options = guest_optimizations & {
        'unreachable-fall-off-traps', 'paired-word-transfers', 'mapped-alignment-traps',
        'trusted-returns', 'ldar-alignment-checks', 'scratch-temporaries', 'shared-return-tails',
        'cross-pc-pairs'}
    if size_options:
        guest_facts = {**(guest_facts or {}), 'size_options': tuple(sorted(size_options))}
    if 'image-words' in guest_optimizations:
        from .sr_image_constants import ImageWords
        writable_got = 'writable-got-words' in guest_optimizations
        image_words = ImageWords(library.source, library.image_base, writable_got=writable_got)
        if image_words.protection_imports:
            raise InputError('SR_GUEST_OPT: image-words: the library imports '
                             + ', '.join(image_words.protection_imports))
        guest_facts = {**(guest_facts or {}), 'image_words': image_words, 'aapcs_calls': True}
        summaries['image_words'] = {'contract': IMAGE_WORDS_CONTRACT, 'writable_got': writable_got}
    return guest_facts, summaries


def _policy_summary(policy, map_records, engine_counts, *, fp_liveness, analyses, vfp_layout):
    """Summary fields for each enabled policy and what it changed."""
    summary = {}
    guest_optimizations = frozenset(policy.guest_optimizations)
    if policy.range_optimizer_version is not None:
        summary["range_optimizer"] = _range_optimizer_summary(map_records, policy.range_optimizer_version)
        summary["range_optimizer"]["size_gate_required"] = policy.range_optimizer_size_gate_required
    if fp_liveness is not None:
        summary['fp_status_liveness'] = fp_liveness
        if 'fp-status-unobserved' in guest_optimizations and fp_liveness['decision'] == 'PROVED':
            from .sr_guest_optimizations import FP_STATUS_CONTRACT
            summary['fp_status_liveness'] = {**fp_liveness, 'contract': FP_STATUS_CONTRACT}
    if guest_optimizations:
        from .sr_guest_optimizations import VERSION as _GUEST_VERSION
        rule_counts = Counter(rule for record in map_records
                              for rule in record.get('engine_lowering', {}).get('rules', ())
                              if rule in {'guest-flag-liveness', 'image-constant', 'cached-guest-base',
                                          STACK_RULE, COMPARE_FORWARD_RULE, FPSCR_FLAG_RULE,
                                          DEAD_WRITE_RULE, *SIZE_RULES})
        from .sr_guest_optimizations import option_disclaimers
        summary['guest_optimizations'] = {
            'version': _GUEST_VERSION, 'enabled': sorted(guest_optimizations),
            'disclaimers': option_disclaimers(guest_optimizations),
            'changed_pcs': dict(sorted(rule_counts.items())),
            'unobserved_status_pcs': sum(record.get('fp_status_liveness') == 'unobserved-status'
                                         for record in map_records),
            **{key: value for key, value in analyses.items() if key != 'image_words'},
        }
        if 'image_words' in analyses:
            summary['guest_optimizations']['image_words'] = analyses['image_words']
        if 'stack-alignment' in guest_optimizations:
            from .sr_guest_optimizations import STACK_ALIGNMENT_CONTRACT
            summary['guest_optimizations']['stack_alignment_contract'] = STACK_ALIGNMENT_CONTRACT
    if vfp_layout is not None:
        from .sr_vfp_layout import RULE as VFP_LAYOUT_RULE
        summary['vfp_layout'] = {**vfp_layout, 'changed_pcs': sum(
            VFP_LAYOUT_RULE in record.get('engine_lowering', {}).get('rules', ())
            for record in map_records)}
    if policy.vfp_alignment != 'strict':
        from .sr_vfp_alignment import VFP_ALIGNMENT_CONTRACT
        summary['vfp_alignment'] = dict(policy=policy.vfp_alignment, qualification='REQUIRED',
            contract=VFP_ALIGNMENT_CONTRACT,
            changed_pc_copies=sum('vfp_alignment' in record for record in map_records))
    if policy.fp_status_batching:
        # This field was part of the original region-v2 options and
        # summary contract. Keep its recorded no-op representation.
        summary['fp_status_batching'] = {
            'version': 'v1', 'deferred_commits': 0, 'guarded_runs': 0, 'functions': 0,
        }
    if policy.engine_lowering_version is not None:
        from .sr_engine_intrinsics import INTRINSIC_COUNT_KEYS
        from .sr_engine_lowering import lowering_contract
        for key in INTRINSIC_COUNT_KEYS:
            engine_counts.setdefault(key, 0)
        changed, changed_pcs, changed_functions, changed_rules = 0, set(), set(), Counter()
        for record in map_records:
            if 'engine_lowering' in record:
                changed += 1
                changed_pcs.add(record['rva'])
                changed_functions.add(record['function'])
                for rule in record['engine_lowering']['rules']:
                    changed_rules[rule] += 1
        summary['engine_lowering'] = {
            'version': policy.engine_lowering_version,
            'qualification': 'REQUIRED',
            'contract': lowering_contract(policy.engine_lowering_version),
            'changed_pc_copies': changed,
            'unique_changed_pcs': len(changed_pcs),
            'functions': len(changed_functions),
            'rules': dict(sorted(changed_rules.items())),
            'counts': dict(sorted(engine_counts.items())),
        }
    return summary


@dataclass(frozen=True, slots=True)
class _EmissionCaches:
    """Stores one emission reads and publishes; ``None`` disables a store."""

    status: Any = None
    analyses: Any = None
    functions: Any = None
    # An earlier translator's functions, reused unless ``may_change`` says its
    # change affects them; ``sample_percent`` of the others is emitted afresh.
    previous: Any = None
    may_change: Callable[[str, Mapping[str, int]], bool] | None = None
    sample_percent: int = 0


def _open_caches(library, policy, static_cache_root, carry_over, *, intrinsics, report):
    status_cache = None
    if static_cache_root is not None and policy.fp_status_liveness == 'auto':
        from .sr_fp_liveness import bind_library_status_cache
        report(phase="bind FP-status proof cache inputs", progress=0.0)
        status_cache = bind_library_status_cache(library, static_cache_root)
    emission_cache = None
    if static_cache_root is not None:
        from .sr_emission_cache import FunctionEmissionCache
        report(phase="bind emission cache inputs", progress=0.0)
        emission_cache = FunctionEmissionCache(
            library, policy, static_cache_root, status_cache=status_cache)
    function_cache = emission_cache if not intrinsics else None
    previous_cache = may_change = None
    sample_percent = 0
    if carry_over is not None:
        if function_cache is None:
            raise InputError('SR_EMIT_CARRY_OVER: carry-over needs the function emission cache')
        may_change = CARRY_OVER_CHANGES[carry_over['affected']]
        previous_cache = function_cache.carried_over(carry_over['binding'])
        sample_percent = int(carry_over.get('sample_percent', 0))
        if carry_over.get('current', True) is False:
            function_cache = None
    return _EmissionCaches(status_cache, emission_cache, function_cache, previous_cache,
                           may_change, sample_percent)


def _emit_owners(library, resolver, census, registry, contract, linter, policy, caches, *,
                 function_dir, guest_facts, intrinsic_contracts, status_unread, workers, report):
    """Restore or emit every function, in library order.

    Returns the owners, the VFP layout they use, and the shared record values
    and schemas their compact records refer to.
    """
    functions, total_functions = resolver.functions, len(resolver.functions)
    guest_optimizations = frozenset(policy.guest_optimizations)
    function_cache, previous_cache = caches.functions, caches.previous
    may_change, sample_percent = caches.may_change, caches.sample_percent
    carry_over_counts = Counter()
    from .sr_vfp_layout import (OPTION as VFP_LAYOUT_OPTION, PACKED as VFP_PACKED,
                                SCALAR_LANES, VERSION as VFP_LAYOUT_VERSION, VfpLayoutRefused,
                                library_gate)
    vfp_layout_summary = None
    publication_counts = Counter()

    def publish_emitted(function, item):
        # Publish each owner as it finishes, so an interrupted emission resumes
        # from every function it already emitted. Records are taken before
        # range binding adds host offsets; the source is the emitter's own text
        # (on disk when a worker wrote it), not a later runtime-baseline copy.
        if function_cache is None:
            return
        if any('template_internal_error' in record for record in item.records):
            publication_counts['template_error'] += 1
            return
        records = [{key: value for key, value in record.items()
                    if key not in {'symbol', 'host_start', 'host_end'}}
                   for record in item.records]
        text = item.text or (function_dir / f"{item.symbol}.s").read_text(encoding="utf-8")
        publication_counts[function_cache.publish(function, item, records, text)] += 1
    if VFP_LAYOUT_OPTION in guest_optimizations:
        refusal = library_gate(library.source)
        if refusal is None and function_cache is not None:
            # An owner refused the layout in an earlier, interrupted emission:
            # resume the packed emission it fell back to.
            refusal = function_cache.restore_vfp_refusal(functions)
        if refusal is None and previous_cache is not None:
            refusal = previous_cache.restore_vfp_refusal(functions)
        if refusal is not None:
            if function_cache is not None:
                function_cache = function_cache.with_vfp_layout(VFP_PACKED)
            if previous_cache is not None:
                previous_cache = previous_cache.with_vfp_layout(VFP_PACKED)
        if refusal is None:
            guest_facts = {**(guest_facts or {}), 'vfp_layout': SCALAR_LANES}
            vfp_layout_summary = {'layout': SCALAR_LANES, 'version': VFP_LAYOUT_VERSION}
        else:
            vfp_layout_summary = {'layout': VFP_PACKED, 'refused': refusal}

    for vfp_attempt in range(2):
        try:
            restored = {}
            pending = []
            carry_over_counts.clear()
            shared, schemas = {}, {}
            cache_lookup_started = time.monotonic()
            for function in functions:
                symbol = entry_symbol(resolver.guest(function.entries[0][0]))
                item = (function_cache.restore(function, symbol)
                        if function_cache is not None else None)
                if item is None and previous_cache is not None:
                    item = previous_cache.restore(function, symbol)
                    if item is None:
                        carry_over_counts['missing'] += 1
                    elif may_change(item['text'], item['counters'], item['records']):
                        carry_over_counts['affected'] += 1
                        item = None
                    elif _carry_over_sampled(function, sample_percent):
                        carry_over_counts['sampled'] += 1
                        item = None
                    else:
                        carry_over_counts['carried'] += 1
                        if function_cache is not None:
                            function_cache.publish(function, SimpleNamespace(
                                symbol=item['symbol'], counters=item['counters'],
                                engine_counts=item['engine_counts']),
                                item['records'], item['text'])
                if item is None:
                    pending.append(function)
                else:
                    cached = Emitted(**item)
                    (function_dir / f"{cached.symbol}.s").write_text(cached.text, encoding="utf-8")
                    cached.imports = tuple(_referenced_imports(cached.text))
                    cached.text = ""
                    restored[function.ordinal] = _compact_records(cached, shared, schemas)
            if carry_over_counts:
                report(phase="function emission carry-over: " + ", ".join(
                           f"{count} {name}" for name, count in sorted(carry_over_counts.items())),
                       progress=20.0, completed=len(restored), total=len(functions))
            if function_cache is not None:
                function_cache.require_unchanged("function emission cache lookup")
                report(phase=f"function emission cache: {len(restored)} hits, {len(pending)} misses "
                             f"({time.monotonic() - cache_lookup_started:.2f}s)",
                       progress=20.0, completed=len(restored), total=len(functions))

            emitted: list[Emitted] = []
            report(phase="emit",
                   progress=20.0, total=total_functions)
            def emission_progress(completed, total, active):
                completed += len(restored)
                total += len(restored)
                if progress_due(completed, total) or active > 1:
                    report(phase="emit",
                           progress=20.0 + 20.0 * completed / max(1, total),
                           completed=completed, total=total, cpus_active=active, cpus_total=workers)

            options = dict(range_optimizer_version=policy.range_optimizer_version,
                           vfp_alignment=policy.vfp_alignment,
                           fp_status_liveness=status_unread,
                           engine_lowering_version=policy.engine_lowering_version,
                           engine_intrinsic_contracts=intrinsic_contracts)
            if 'fp-status-unobserved' in guest_optimizations:
                options['fp_status_unobserved'] = True
            if guest_facts is not None:
                options['guest_facts'] = guest_facts
            if workers > 1 and pending:
                emitted = _emit_parallel(resolver, census, registry, contract, options=options,
                    linter=linter, workers=workers, progress=emission_progress,
                    function_dir=function_dir, functions=pending, on_emitted=publish_emitted)
            else:
                for completed, function in enumerate(pending, 1):
                    item = FunctionEmitter(
                        resolver, function, census, registry, contract, template_linter=linter,
                        **options).emit()
                    publish_emitted(function, item)
                    emitted.append(_compact_records(item, shared, schemas))
                    emission_progress(completed, len(pending), 1)
        except VfpLayoutRefused as refused:
            if vfp_attempt or guest_facts is None or guest_facts.get('vfp_layout') != SCALAR_LANES:
                raise
            # Some owner cannot take the layout: emit the whole library packed.
            # The refusal is published so a resumed emission skips straight to
            # the packed entries, which are bound apart from scalar-lanes ones.
            guest_facts = {**guest_facts, 'vfp_layout': VFP_PACKED}
            vfp_layout_summary = {'layout': VFP_PACKED, 'refused': str(refused)}
            if function_cache is not None:
                function_cache.publish_vfp_refusal(functions, str(refused))
                function_cache = function_cache.with_vfp_layout(VFP_PACKED)
            if previous_cache is not None:
                previous_cache = previous_cache.with_vfp_layout(VFP_PACKED)
            report(phase=f"VFP scalar lanes refused, emitting packed: {refused}",
                   progress=20.0)
            continue
        break
    if function_cache is not None and pending:
        report(phase=f"function emission cache publication: {publication_counts['stored']} stored, "
                     f"{publication_counts['budget']} skipped for budget",
               progress=40.0, completed=len(pending), total=len(pending))
    restored.update((function.ordinal, item)
                    for function, item in zip(pending, emitted, strict=True))
    emitted = [restored[function.ordinal] for function in functions]
    return emitted, vfp_layout_summary, shared, schemas


@legacy_optimizer_keywords
def emit_library(
    library: EmitLibrary,
    output_dir: Path,
    *,
    options: EmissionOptions | None = None,
    assemble: bool = True,
    workers: int | None = None,
    assembler: str = "aarch64-linux-gnu-as",
    diagnostic_map: bool = False,
    range_optimizer_version: str | None = None,
    range_optimizer_size_gate_required: bool = True,
    fp_status_batching: bool = False,
    engine_lowering_version: str | None = None,
    engine_intrinsic_contracts: Mapping | None = None,
    emission_workers: int = 1,
    runtime_baseline_dir: Path | None = None,
    fp_status_liveness: str = 'eager',
    vfp_alignment: str = 'strict',
    guest_optimizations: Iterable[str] = (),
    guest_flag_boundary: str | None = None,
    compact_map_index: bool = False,
    static_cache_root: Path | None = None,
    carry_over: Mapping[str, Any] | None = None,
    progress_callback: Callable[[Mapping[str, Any]], object] | None = None,
) -> dict[str, Any]:
    """Emit ``library`` into ``output_dir``.

    ``carry_over`` reuses functions an earlier translator emitted into the
    same cache: ``binding`` is that translator's function cache binding,
    ``affected`` names the change (``CARRY_OVER_CHANGES``) whose predicate
    selects the functions to emit again, and ``sample_percent`` re-emits a
    fixed share of the others. With ``current: false`` (the determinism
    emission) functions are neither restored from nor published to the
    current binding, so affected and sampled functions are emitted afresh.
    """
    legacy = EmissionOptions(
        assemble=assemble, diagnostic_map=diagnostic_map,
        range_optimizer_version=range_optimizer_version,
        range_optimizer_size_gate_required=range_optimizer_size_gate_required,
        fp_status_batching=fp_status_batching, engine_lowering_version=engine_lowering_version,
        fp_status_liveness=fp_status_liveness, vfp_alignment=vfp_alignment,
        guest_optimizations=tuple(guest_optimizations), guest_flag_boundary=guest_flag_boundary,
    )
    if options is not None and legacy != EmissionOptions():
        raise InputError("SR_EMIT_OPTIONS: pass options or individual policies")
    policy = options or legacy
    policy.validate()
    assemble = policy.assemble
    diagnostic_map = policy.diagnostic_map
    range_optimizer_version = policy.range_optimizer_version
    range_optimizer_size_gate_required = policy.range_optimizer_size_gate_required
    fp_status_batching = policy.fp_status_batching
    engine_lowering_version = policy.engine_lowering_version
    fp_status_liveness = policy.fp_status_liveness
    vfp_alignment = policy.vfp_alignment
    guest_optimizations = frozenset(policy.guest_optimizations)
    guest_flag_boundary = policy.guest_flag_boundary
    report = _Reporter(progress_callback, f"sr-b1-{library.name}")
    if engine_intrinsic_contracts and engine_lowering_version is None:
        raise InputError('SR_ENGINE_LOWERING: intrinsic contracts require engine lowering')
    worker_count = workers or os.cpu_count() or 1
    load_workers = min(worker_count, 64)
    if type(emission_workers) is not int or not 1 <= emission_workers <= 64:
        raise InputError('SR_EMIT_WORKERS: emission worker count must be 1..64')
    caches = _open_caches(library, policy, static_cache_root, carry_over,
                          intrinsics=bool(engine_intrinsic_contracts), report=report)
    report(phase="load packets",
           progress=0.0)
    functions, plt, shared = load_library_functions(
        library, workers=load_workers,
        parallel_progress=lambda _completed, active, total: report(phase='load packets',
            progress=0.0, cpus_active=active, cpus_total=total))
    report(phase="load landing pads and census",
           progress=0.3, total=len(functions))
    eh_analysis = attach_landing_pads(library, functions)
    census = load_census_templates(library.census)
    report(phase="build resolver",
           progress=0.6, total=len(functions))
    resolver = _Resolver(library, functions, plt, shared)
    resolver.build()
    resolver.noreturn_local_calls = 'noreturn-local-calls' in guest_optimizations
    report(phase="prepare source decodes",
           progress=0.8, total=len(functions))
    decode_started = time.monotonic()

    def decode_progress(completed):
        report(phase=f"source decode preparation ({time.monotonic() - decode_started:.2f}s)",
               progress=0.8, completed=completed)

    decode_counts = _prepare_decodes(functions, library.image_base, report=decode_progress)
    fp_liveness = None
    if fp_status_liveness == 'auto':
        from .sr_fp_liveness import cached_library_status_proof, library_status_proof

        def status_progress(completed, total):
            report(phase="FP-status reader proof (instruction copies)",
                   progress=1 + 4 * completed / max(1, total), completed=completed, total=total)

        if caches.status is None:
            fp_liveness = library_status_proof(
                functions, library.source, library.image_base, progress_callback=status_progress,
            )
        else:
            fp_liveness = cached_library_status_proof(
                functions, library, caches.status, progress_callback=status_progress,
            )
    contract = get_sr_contract()
    validate_sr_contract(contract)
    linter = TemplateLinter(contract)
    registry = product_registry()
    library_dir = output_dir / library.name
    function_dir = library_dir / "functions"
    function_dir.mkdir(parents=True, exist_ok=False)

    # Pass 1 discovers call-target and continuation entries that other
    # functions need; pass 2 emits every function with the complete sets.
    total_functions = len(functions)
    report(phase="discover",
           progress=5.0, total=total_functions)
    def discovery_progress(completed, active):
        if progress_due(completed, total_functions):
            report(phase="discover",
                   progress=5.0 + 14.0 * completed / max(1, total_functions),
                   completed=completed, total=total_functions,
                   cpus_active=active, cpus_total=emission_workers)

    _discover_functions(resolver, census, registry, contract, linter, emission_workers,
                        discovery_progress)
    # Discovery can introduce catch facts. Freeze the complete continuation
    # frame plan after those facts settle and before any parallel emission.
    resolver.private_frame_owners.clear()
    for function in functions:
        local_subroutine_targets(resolver, function)
    extra_snapshot = {key: set(value) for key, value in resolver.extra_entries.items()}
    continuation_snapshot = {key: set(value) for key, value in resolver.continuations.items()}
    catch_snapshot = {function.ordinal: dict(function.catch_pads) for function in functions}

    guest_facts, analysis_summary = _guest_optimization_facts(
        library, library_dir, resolver, policy, caches.analyses, caches.previous,
        workers=load_workers, report=report)
    emitted, vfp_layout_summary, shared, schemas = _emit_owners(
        library, resolver, census, registry, contract, linter, policy, caches,
        function_dir=function_dir, guest_facts=guest_facts,
        intrinsic_contracts=engine_intrinsic_contracts,
        status_unread=fp_liveness is not None and fp_liveness['decision'] == 'PROVED',
        workers=emission_workers, report=report)
    if (
        {key: set(value) for key, value in resolver.extra_entries.items()} != extra_snapshot
        or {key: set(value) for key, value in resolver.continuations.items()} != continuation_snapshot
        or {function.ordinal: dict(function.catch_pads) for function in functions} != catch_snapshot
    ):
        raise InputError("SR_EMIT_FIXPOINT: entry discovery did not converge in two passes")

    template_errors = Counter(
        (json.dumps(error['form'], sort_keys=True, separators=(',', ':')), error['exception'])
        for item in emitted for record in item.records
        if (error := record.get('template_internal_error')) is not None
    )
    runtime_preservation = None
    if runtime_baseline_dir is not None:
        from .sr_runtime_owner_baseline import preserve_runtime_owners
        report(phase="preserve owners without isolated runtime contracts", progress=40.0)
        candidates = emitted
        emitted, runtime_preservation = preserve_runtime_owners(
            emitted, runtime_baseline_dir, function_dir=function_dir,
            progress=lambda completed, total, workers: report(phase="preserve runtime owners: baseline sources", progress=40.0,
                completed=completed, total=total, cpus_active=workers, cpus_total=workers))
        for function, original, final in zip(functions, candidates, emitted, strict=True):
            if original is not final:
                from .sr_vfp_layout import SCALAR_LANES, names_layout_homes
                if (vfp_layout_summary is not None
                        and vfp_layout_summary['layout'] == SCALAR_LANES):
                    if names_layout_homes(final.text.splitlines()):
                        # Unchanged baseline bytes stay packed. S8-S15 are
                        # caller-saved, so no value crosses its boundaries.
                        vfp_layout_summary.setdefault('packed_owners', []).append(
                            function.function_id)

    sources: list[Path] = []
    imports_referenced: set[str] = set()
    counters: Counter[str] = Counter()
    engine_counts: Counter[str] = Counter()
    owners: list[OwnerRecords] = []
    report(phase="write",
           progress=40.0, total=total_functions)
    for completed, item in enumerate(emitted, 1):
        path = function_dir / f"{item.symbol}.s"
        if item.imports is None:
            path.write_text(item.text, encoding="utf-8")
            imports_referenced.update(_referenced_imports(item.text))
        else:
            imports_referenced.update(item.imports)
        sources.append(path)
        item.text = ""  # on disk now; the largest per-function object
        counters.update(item.counters)
        engine_counts.update(item.engine_counts)
        # Preserved baseline owners arrive as plain rows.
        _compact_records(item, shared, schemas).records.symbol = item.symbol
        owners.append(item.records)
        if progress_due(completed, total_functions):
            report(phase="write",
                   progress=40.0 + 10.0 * completed / total_functions,
                   completed=completed, total=total_functions)
    map_records = MapRecords(owners)

    assembly, stripped_maps = _assemble_library(
        library_dir, sources, owners, assembler=assembler, workers=workers,
        worker_count=worker_count, keep_map=diagnostic_map, report=report,
    ) if assemble else ({"assembled": 0, "failures": []}, 0)
    report(phase="write map, entries and landing pads", progress=95.0)
    entries = _library_entries(resolver, functions)
    landing_pads = pad_records(
        library.name, library.image_base,
        (function for function in functions if function.catch_owner),
        {function.ordinal: item.symbol
         for function, item in zip(functions, emitted, strict=True)},
    )
    with (library_dir / "landing-pads.jsonl").open("w", encoding="utf-8") as handle:
        for row in landing_pads:
            handle.write(json.dumps(row, sort_keys=True, separators=(",", ":")) + "\n")
    _write_jsonl_gz(library_dir / "sr-map.jsonl.gz", map_records)
    with (library_dir / "entries.jsonl").open("w", encoding="utf-8") as handle:
        for entry in entries:
            handle.write(json.dumps(entry, sort_keys=True, separators=(",", ":")) + "\n")
    report(phase="function table", progress=96.0)
    function_table = build_function_table(
        map_records, entries, validate_nonoverlap=False,
    )
    write_json(library_dir / "function-table.json", {
        "schema": "armport_sr_function_table_v1",
        "schema_version": 1,
        "library": library.name,
        "address_basis": "function_object_relative",
        "functions": function_table,
    })
    report(phase="coverage gate", progress=97.0)
    coverage = _coverage_gate(resolver, functions, map_records)
    source_digest = stable_digest(dict(zip((path.name for path in sources), sha256_files(
        sources, progress=lambda completed, total, workers: report(phase="source identity",
            progress=97.0 + 2.5 * completed / max(1, total), completed=completed, total=total,
            cpus_active=workers, cpus_total=workers)))))
    summary = {
        "schema_version": SR_EMIT_SCHEMA_VERSION,
        "library": library.name,
        "image_base": library.image_base,
        "functions": len(functions),
        "packet_pcs": sum(len(function.pcs) for function in functions),
        "mapped_pcs": len(map_records),
        "unique_guest_pcs": len({record["rva"] for record in map_records}),
        "shared_tail_copies": sum(1 for record in map_records if record["shared_tail"]),
        "fallback_lookup_pcs": sum(1 for record in map_records if record["ownership"] != "owned_packet"),
        "entries": Counter(entry["kind"] for entry in entries),
        "transfers": dict(sorted(counters.items())),
        "untranslated_code": untranslated_code(
            map_records, loaded_constants(pc.decoded for function in functions for pc in function.pcs)),
        "prepared_decode": decode_counts,
        "identity_scope": "pc-local-rewrites-before-cross-pc-lowering-v1",
        "template_internal_errors": {
            "total": sum(template_errors.values()),
            "by_form": [
                {"form": json.loads(form), "exception": exception, "count": count}
                for (form, exception), count in sorted(template_errors.items())
            ],
        },
        "imports_referenced": len(imports_referenced),
        "assembly": {"assembled": assembly["assembled"], "failures": len(assembly["failures"]),
                     "first_failures": assembly["failures"][:5]},
        "instruction_map": {
            "product": "embedded" if diagnostic_map else "stripped",
            "objects_stripped": stripped_maps,
        },
        "coverage": coverage,
        "non_local_control": {
            **eh_analysis.summary(),
            "catch_owners": sum(function.catch_owner for function in functions),
            "pads": dict(sorted(Counter(row["source"] for row in landing_pads).items())),
        },
        "source_digest": source_digest,
        "private_call_frame_policy": PRIVATE_CALL_FRAME_POLICY,
        "emission_options_digest": policy.contract_digest(),
    }
    if runtime_preservation is not None:
        summary['runtime_baseline_preservation'] = runtime_preservation
    summary |= _policy_summary(policy, map_records, engine_counts, fp_liveness=fp_liveness,
                               analyses=analysis_summary, vfp_layout=vfp_layout_summary)
    summary["entries"] = dict(sorted(summary["entries"].items()))
    summary["decision"] = (
        "PASS" if coverage["status"] == "passed" and not assembly["failures"]
        and (assembly["assembled"] == len(sources) or not assemble) else "FAIL"
    )
    if (
        range_optimizer_version is not None
        and range_optimizer_size_gate_required
        and summary["range_optimizer"]["top_five_gate"]["decision"] != "PASS"
    ):
        summary["decision"] = "FAIL"
    if compact_map_index and summary["decision"] == "PASS":
        map_path = library_dir / "sr-map.jsonl.gz"
        report(phase="index instruction map",
               progress=99.5)
        summary["jsonl_indexes"] = {map_path.name: publish_compact_index(map_path)}
    write_json(library_dir / "emit-summary.json", summary)
    report(phase="complete",
           progress=100.0, completed=total_functions, total=total_functions)
    return summary


def _coverage_gate(
    resolver: _Resolver, functions: Sequence[_Function], records: Sequence[Mapping[str, Any]]
) -> dict[str, Any]:
    per_pc: dict[int, list[str]] = defaultdict(list)
    for record in records:
        per_pc[record["rva"]].append(record["function"])
    expected = {pc.rva for function in functions for pc in function.pcs}
    duplicates_outside_shared = [
        rva for rva, owners in per_pc.items()
        if len(owners) > 1 and not resolver.in_shared_tail(rva)
    ]
    repeated_in_one_function = [
        rva for rva, owners in per_pc.items() if len(owners) != len(set(owners))
    ]
    missing = expected - set(per_pc)
    status = "passed" if not (duplicates_outside_shared or repeated_in_one_function or missing) else "failed"
    return {
        "status": status,
        "packet_pcs": len(expected),
        "mapped_unique_pcs": len(per_pc),
        "missing": len(missing),
        "duplicates_outside_shared_tail": len(duplicates_outside_shared),
        "repeated_within_function": len(repeated_in_one_function),
    }


def validate_range_optimizer_size_scope(
    library_names: Sequence[str], scope: Sequence[str] | None,
    *, product_profile: Mapping[str, Any] | None = None,
) -> frozenset[str]:
    """Predeclare size gates while retaining the supplied product images."""
    names = frozenset(library_names)
    if len(names) != len(library_names):
        raise InputError("SR_B4_SCOPE: duplicate emission library")
    if scope is None:
        return names
    from .sr_product import load_product_profile

    profile = product_profile if product_profile is not None else load_product_profile()
    selected = frozenset(scope)
    required_games = names & {
        image["name"] for image in profile["images"] if image["name"] != "sr_guest_support"
    }
    if not selected or len(selected) != len(scope) or not selected <= names:
        raise InputError("SR_B4_SCOPE: size cohort must name distinct emitted libraries")
    if not required_games <= selected:
        raise InputError("SR_B4_SCOPE: supplied game libraries cannot leave the size cohort")
    return selected


@legacy_optimizer_keywords
def run_sr_emit(
    libraries: Sequence[EmitLibrary],
    output_dir: Path,
    *,
    workers: int | None = None,
    link_kit_build_id: str | None = None,
    linked_images: Mapping[str, Path] | None = None,
    diagnostic_map: bool = False,
    range_optimizer_version: str | None = None,
    range_optimizer_size_gate_libraries: Sequence[str] | None = None,
    fp_status_batching: bool = False,
    engine_lowering_version: str | None = None,
    engine_intrinsic_contracts: Mapping[str, Mapping] | None = None,
    emission_workers: int = 1,
    fp_status_liveness: str = 'eager',
    vfp_alignment: str = 'strict',
    product_profile: Mapping[str, Any] | None = None,
    progress_callback: Callable[[Mapping[str, Any]], object] | None = None,
) -> dict[str, Any]:
    if type(emission_workers) is not int or not 1 <= emission_workers <= 64:
        raise InputError('SR_EMIT_WORKERS: emission worker count must be 1..64')
    if range_optimizer_version is not None:
        require_range_optimizer_version(range_optimizer_version)
    elif range_optimizer_size_gate_libraries is not None:
        raise InputError("SR_B4_SCOPE: size cohort requires a range optimizer version")
    library_values = tuple(libraries)
    if product_profile is not None:
        from .sr_product import product_image_bases

        bases = product_image_bases(product_profile)
        if (len({library.name for library in library_values}) != len(library_values)
                or any(library.name not in bases or library.image_base != bases[library.name]
                       for library in library_values)):
            raise InputError("SR_EMIT_PRODUCT: library set or image base differs from explicit product")
    if range_optimizer_size_gate_libraries is None and product_profile is not None:
        # An explicit product declares its size cohort: the game images, not
        # the small runtime support image (opt-construct uses the same scope).
        range_optimizer_size_gate_libraries = sorted(
            {image["name"] for image in product_profile["images"] if image["name"] != "sr_guest_support"}
            & {library.name for library in library_values}) or None
    size_scope = validate_range_optimizer_size_scope(
        tuple(library.name for library in library_values), range_optimizer_size_gate_libraries,
        product_profile=product_profile,
    )
    output_dir = output_dir.resolve()
    if output_dir.exists() and any(output_dir.iterdir()):
        raise InputError(f"SR_EMIT_OUTPUT: output namespace is not empty: {output_dir}")
    output_dir.mkdir(parents=True, exist_ok=True)
    started = time.monotonic()
    _progress(progress_callback, started=started, stage="sr-b1-emit", phase="planning",
              progress=0.0, total=len(library_values))
    summaries = []
    for index, library in enumerate(library_values):
        def report_library(event: Mapping[str, Any], *, offset: int = index) -> object | None:
            if progress_callback is None:
                return None
            value = dict(event)
            local = float(value.get("progress", 0.0))
            overall = (
                (offset + local / 100.0) * 100.0 / len(library_values)
            )
            value.update(stage="sr-b1-emit", phase=f"{library.name}: {value.get('phase', '')}",
                         progress=local, task_progress=overall,
                         total_progress_all_tasks=overall,
                         items_completed=offset, items_total=len(library_values))
            return progress_callback(value)

        summaries.append(emit_library(
            library,
            output_dir,
            workers=workers,
            options=EmissionOptions(
                diagnostic_map=diagnostic_map,
                range_optimizer_version=range_optimizer_version,
                range_optimizer_size_gate_required=library.name in size_scope,
                fp_status_batching=fp_status_batching,
                fp_status_liveness=fp_status_liveness,
                vfp_alignment=vfp_alignment,
                engine_lowering_version=engine_lowering_version,
            ),
            engine_intrinsic_contracts=(engine_intrinsic_contracts or {}).get(library.name),
            emission_workers=emission_workers,
            progress_callback=report_library,
        ))
    report = {
        "schema_version": SR_EMIT_SCHEMA_VERSION,
        "libraries": summaries,
        "decision": "PASS" if all(item["decision"] == "PASS" for item in summaries) else "FAIL",
    }
    if product_profile is not None:
        report["product"] = dict(product_profile)
    if report["decision"] == "PASS" and link_kit_build_id is not None:
        report["symbolizer"] = write_symbolizer_artifact(
            {item["library"]: output_dir / item["library"] for item in summaries},
            output_dir / "link-kit",
            build_id=link_kit_build_id,
            linked_images=linked_images,
        )
    write_json(output_dir / "sr-emit-summary.json", report)
    _progress(progress_callback, started=started, stage="sr-b1-emit", phase="complete",
              progress=100.0, completed=len(library_values), total=len(library_values))
    return report

#!/usr/bin/env python3
"""Run the frozen SR-B3 function pilot with coverage-guided inputs."""

from __future__ import annotations

import argparse
import gzip
import json
import multiprocessing
import os
import re
import sys
import time
from bisect import bisect_left, bisect_right
from collections import defaultdict
from concurrent.futures import ProcessPoolExecutor, ThreadPoolExecutor, as_completed
from dataclasses import replace
from pathlib import Path
from typing import Any, Callable, Sequence
from types import SimpleNamespace

from armport.errors import InputError
from armport.sr_function_prepare import NativeArtifactPreparer, NativeIntercepts, optional_function_preparer
from armport.io import read_json, read_jsonl, stable_digest, write_json, write_jsonl
from armport.progress_reporting import ProgressReporter
from armport.sr_b3 import (
    SrTargetBoundary,
    SrTargetMapIndex,
    SrTargetTransfer,
    bind_target_pc_map,
    build_source_intercept_index,
    build_real_batch,
    plan_function_stack,
    load_prelinked_pages,
    load_target_boundaries,
    load_target_map_index,
    load_target_references,
    source_fault_alignments,
    packet_index,
    resolve_target_boundary,
    source_call_returns,
)


# Emergency watchdog only. Selection uses deterministic block visits; hitting
# this deadline stops qualification instead of silently changing its inputs.
COVERAGE_CPU_BUDGET_US = 10_000_000
# The tested owners' own entries resolve natively, e.g. recursion through a GOT slot.
SELF_ENTRY_POLICY = 'tested-owner-entries-native-v1'
COVERAGE_MAX_REJECTED_BATCHES = 64
COVERAGE_MAX_POST_SELECTION_REJECTED_BATCHES = 8
COVERAGE_COMPARISON_BATCH_FLOOR = 4
FP_MIXED_INPUT_POLICY = 'fp-bounded-mixed-arguments-v1'
RANGE_MIXED_INPUT_POLICY = 'fp-copy-range-bounded-mixed-arguments-v1'
LOOP_MIXED_INPUT_POLICY = 'fp-memory-loop-bounded-mixed-arguments-v1'
OBJECT_MIXED_INPUT_POLICIES = (FP_MIXED_INPUT_POLICY, RANGE_MIXED_INPUT_POLICY, LOOP_MIXED_INPUT_POLICY)
OBJECT_INPUT_SELECTION = {
    FP_MIXED_INPUT_POLICY: 'decoded-fp-or-dynamic-add-sub-sp-bounded-else-seed-mixed-v2',
    RANGE_MIXED_INPUT_POLICY: 'decoded-fp-dynamic-sp-or-copy-range-bounded-else-seed-mixed-v1',
    LOOP_MIXED_INPUT_POLICY: 'decoded-fp-dynamic-sp-copy-range-or-loaded-call-loop-bounded-else-seed-mixed-v1',
}
COPY_BOUNDARIES = frozenset({'memcpy', 'memmove', '__aeabi_memcpy', '__aeabi_memcpy4',
                             '__aeabi_memcpy8', '__aeabi_memmove', '__aeabi_memmove4',
                             '__aeabi_memmove8'})
CALLEE_SAVED_CORE = frozenset(f'r{n}' for n in range(4, 12))
CORE_ALIASES = {'sb': 'r9', 'sl': 'r10', 'fp': 'r11'}
LOOP_CONDITIONS = frozenset({'bne', 'beq', 'bcs', 'bhs', 'bcc', 'blo', 'bhi',
                             'bls', 'bge', 'blt', 'bgt', 'ble'})
from armport.sr_coverage_fn import (
    SR_COVERAGE_BLOCK_BUDGET,
    SrCoverageBlock,
    SrCoverageCounters,
    SrCoverageInputBatch,
    SrCoverageUnavailable,
    retain_rejected_coverage_input,
    coverage_guided_inputs,
    pcs_in_covered_blocks,
)
from armport.sr_target_fn import NativeFunctionTargetRunner, SrProductFunctionImage, SrTargetIntercept, SrTargetNativeEntry
from armport.sr_vectors import SR_FUNCTION_VECTOR_GENERATOR_VERSION, function_scalar_edge_indices
from armport.sr_work_cache import work_environment_identity, BoundedWorkCache
from armport.sr_static_stage_cache import implementation_inputs
from armport.sr_initialization_cache import (
    InitializationCache, initialization_inputs, candidates_record, restore_candidates,
    selected_record, restore_selected, helpers_record, restore_helpers,
    ranges_record, restore_ranges, blocks_record, restore_blocks,
    map_record, restore_map, validate_static_plan,
)
from armport.sr_function_worker_pool import create_function_client
from armport.sr_http_transport import WORKER_TEMPFAIL, is_worker_loss
from armport.sr_ledger import (
    capture_function_build_binding, read_ledger_libraries, verify_function_build_binding,
)
from armport.sr_verify_fn import (
    SR_FUNCTION_COVERAGE_STACK_BUDGET,
    SR_FUNCTION_COVERAGE_BLOCK_BUDGET,
    SR_FUNCTION_EVENT_LIMIT,
    SR_FUNCTION_INTERCEPT_FUNCTION,
    SR_FUNCTION_INTERCEPT_SVC,
    SR_FUNCTION_MAX_EVENTS_PER_VECTOR,
    SR_FUNCTION_HTTP_OUTPUT_BYTES,
    SR_FUNCTION_MAX_OUTPUT_BYTES,
    SR_FUNCTION_PAGE_EXECUTE,
    SR_FUNCTION_PAGE_WRITE,
    SrFunctionCandidate,
    SrFunctionIntercept,
    SrFunctionHttpClient,
    add_target_fault_guards,
    compare_function_results,
    compare_function_batches,
    compare_cutoff_prefixes,
    cutoff_prefix_length,
    load_observation_contracts,
    compose_observation_contracts,
    observation_contract_label,
    observation_perturbations,
    encode_function_batch,
    function_evidence_record,
    load_function_candidates,
    update_function_batch_coordinates,
)


def parser() -> argparse.ArgumentParser:
    value = argparse.ArgumentParser(description=__doc__)
    value.add_argument("--endpoint", default=os.environ.get("ARMPORT_ENDPOINT"))
    value.add_argument('--remote-devices', type=Path,
                       help='JSON device endpoints, token environment names and per-device workers')
    value.add_argument("--auth-token-env", default="ARMPORT_TOKEN")
    value.add_argument("--cache", type=Path, required=True)
    policy = value.add_mutually_exclusive_group()
    policy.add_argument("--cache-read-policy", choices=("reuse", "fresh"), default="reuse",
                        help="reuse validated work by default; fresh is required for acceptance/replay")
    policy.add_argument("--uncached", dest="cache_read_policy", action="store_const", const="fresh",
                        help="bypass execution cache reads and force fresh Android children")
    value.add_argument('--init-cache-read-policy', choices=('reuse', 'fresh', 'off'), default='reuse',
                       help='static initialization only; independent of fresh execution/replay')
    value.add_argument("--cache-max-mib", type=int, default=None,
                       help="optional cache capacity limit; default unlimited; 0 disables writes")
    value.add_argument("--cache-reserve-mib", type=int, default=1024,
                       help="minimum free disk headroom for optional cache writes")
    value.add_argument('--stage-checkpoint-cache', type=Path,
                       help='stable compact cache written only at stage termination')
    value.add_argument('--execution-pass',
                       help='identity separating forward and replay stage checkpoints')
    value.add_argument('--checkpoint-carry-over-keys', default='',
                       help='comma-separated input-contract keys added since a stored stage '
                            'checkpoint; its completed prefix is restored under the current contract')
    value.add_argument('--control-timeout-seconds',type=float,default=3.0,
                       help='idempotent metadata request timeout; does not shorten native execution/uploads')
    value.add_argument("--pilot", type=Path, required=True)
    value.add_argument("--ledger-build-config", type=Path,
                       help="optional F1 library bindings captured before execution; required for F1 D columns")
    value.add_argument("--cohort-mode", choices=("pilot", "all-s-tier", "affected"), default="pilot",
                       help="execute the frozen pilot, complete S-tier plan or complete affected-function plan")
    value.add_argument("--prelinked-dir", type=Path, required=True)
    value.add_argument('--shipped-product-library', action='append', default=[],
                       help='NAME=final Android DSO; preserve its linked instruction bytes and relative layout')
    value.add_argument("--support-emit", type=Path, required=True,
                       help="SR-C1 support emit directory for G2G boundary entries")
    value.add_argument(
        "--target-runner", type=Path,
        help="current generic target runner; defaults to the first target-link artifact",
    )
    value.add_argument(
        "--library", action="append", required=True,
        metavar="NAME:PACKETS:EMIT:TARGET_LINK:COVERAGE",
    )
    value.add_argument("-o", "--output-dir", type=Path, required=True)
    value.add_argument("--coverage-budget-seconds", type=float, default=60.0)
    value.add_argument("--coverage-max-batches", type=int, default=4096)
    value.add_argument('--coverage-snapshot-budget-mib', type=int,
                       help='bound ARMv7 snapshot scan work per coverage probe; product comparisons keep their event limit')
    value.add_argument('--coverage-stop-policy', choices=(
                           'wall-time-v1', 'deterministic-batches-v1', 'deterministic-resource-batches-v2'),
                       default='wall-time-v1',
                       help='deterministic mode treats elapsed-time exhaustion as failure, never a successful prefix')
    value.add_argument('--coverage-call-timeout-seconds',type=float,default=300.0,
                       help='parent-owned deadline for isolated native coverage calls; retains exact failed input')
    value.add_argument('--max-output-bytes', type=int, default=SR_FUNCTION_HTTP_OUTPUT_BYTES,
                       help='predeclare the bounded native result budget; large results require negotiated binary wait')
    value.add_argument("--input-profile", choices=("seeded", "bounded-object-v1", "bounded-arguments-v1", "mixed-arguments-v1", *OBJECT_MIXED_INPUT_POLICIES), default="seeded",
                       help="predeclare input fixtures for the entire cohort; legacy seeded bytes remain unchanged")
    value.add_argument('--noreturn-boundaries', action='store_true',
                       help='stop at extraction-proved opaque noreturn callees, without fabricating returns')
    value.add_argument('--native-helper-plan', type=Path,
                       help='opt in to bounded native loop helpers from this complete validated function plan')
    value.add_argument('--import-veneers', action='store_true',
                       help='preserve source-proved import PLT effects at opaque boundaries')
    value.add_argument('--synthetic-call-links', action='store_true',
                       help='admit source-proved A32 PC-to-LR links at direct branch boundaries')
    value.add_argument('--math-input-contracts', action='store_true',
                       help='predeclare valid imported-math return domains for fixed entry-prefix calls')
    value.add_argument(
        "--workers", type=int,
        help="concurrent remote ARM32 children (default: advertised maximum)",
    )
    value.add_argument("--preparation-workers", type=int, default=min(4, os.cpu_count() or 1),
                       help="isolated local coverage processes; 1 retains serial preparation")
    value.add_argument("--function-workers", type=int, default=1,
                       help="pipeline independent functions in up to this many isolated local processes")
    value.add_argument(
        "--progress-server", default=None,
        help="best-effort remote progress base URL",
    )
    value.add_argument("--check-observation-masks", action="store_true",
                       help="Run source-only entry flag perturbations for masked differences")
    value.add_argument("--no-remote-progress", action="store_true")
    value.add_argument(
        "--max-events-per-vector", type=int,
        default=SR_FUNCTION_MAX_EVENTS_PER_VECTOR,
    )
    value.add_argument("--start", type=int, default=0,
                       help="diagnostic start offset into the frozen pilot")
    value.add_argument("--limit", type=int,
                       help="diagnostic limit; use 300 for the predeclared pilot")
    return value


def spec(raw: str) -> tuple[str, Path, Path, Path, Path]:
    fields = raw.split(":", 4)
    if len(fields) != 5 or not fields[0]:
        raise SystemExit("library spec needs NAME:PACKETS:EMIT:TARGET_LINK:COVERAGE")
    return fields[0], *(Path(value) for value in fields[1:])


def shipped_product_paths(values, libraries):
    result = {}
    for value in values:
        name, separator, path = value.partition('=')
        if not separator or not name or not path or name in result:
            raise InputError('SR_FUNCTION_SHIPPED_PRODUCT: invalid or duplicate library binding')
        result[name] = Path(path)
    if result and set(result) != set(libraries):
        raise InputError('SR_FUNCTION_SHIPPED_PRODUCT: bind every declared library exactly once')
    return result


def load_blocks(path: Path) -> dict[str, tuple[SrCoverageBlock, ...]]:
    grouped: dict[str, list[SrCoverageBlock]] = defaultdict(list)
    with gzip.open(path, "rt", encoding="utf-8") as handle:
        for line in handle:
            record = json.loads(line)
            function_id = str(record.get("function", ""))
            if not function_id:
                raise SystemExit("SR_FUNCTION_PILOT: coverage function is missing")
            grouped[function_id].append(SrCoverageBlock(
                function_id=function_id,
                function_symbol=str(record["function_symbol"]),
                counter_symbol=str(record["counter_symbol"]),
                counter_index=int(record["counter_index"]),
                guest_pc=int(record["guest_pc"]),
                rva=int(record["rva"]),
            ))
    values = {}
    for function_id, records in grouped.items():
        ordered = tuple(sorted(records, key=lambda item: item.counter_index))
        if tuple(item.counter_index for item in ordered) != tuple(range(len(ordered))):
            raise SystemExit("SR_FUNCTION_PILOT: coverage block indices are not canonical")
        values[function_id] = ordered
    return values


def target_bindings(
    image: SrProductFunctionImage,
    candidate: SrFunctionCandidate,
    packet: dict[str, Any],
    source: tuple[SrFunctionIntercept, ...],
    boundaries: tuple[SrTargetBoundary, ...],
    transfers: tuple[SrTargetTransfer, ...],
    prelinked_dir: Path,
    emit_library_dir: Path,
    *,
    references: frozenset[str] | None = None,
    source_roles=None,
    source_svc_sites=None,
    import_veneers=None,
    target_map=None,
) -> tuple[int, tuple[SrTargetIntercept, ...]]:
    function_id = candidate.function_id
    primary = image.primary_by_function.get(function_id)
    if primary is None:
        raise InputError("SR_FUNCTION_TARGET_BINDING: active primary is not unique")
    if references is None:
        references = load_target_references(emit_library_dir, primary.symbol)
    missing_functions = {
        symbol for symbol in references if symbol.startswith(("sr_f_", "sr_fc_"))
    } - image.entries_by_symbol.keys()
    if missing_functions:
        raise InputError("SR_FUNCTION_TARGET_BINDING: referenced function entry is absent")
    if source_roles is None:
        source_roles = (source.roles if isinstance(source, NativeIntercepts) else
                        {(item.intercept_kind, item.target) for item in source})
    if source_svc_sites is None:
        source_svc_sites = (source.svc_sites if isinstance(source, NativeIntercepts) else {
            item.guest_address & ~1: item for item in source
            if item.intercept_kind == SR_FUNCTION_INTERCEPT_SVC})
    bindings: list[SrTargetIntercept] = []

    def append_if_admitted(binding: SrTargetIntercept) -> None:
        if binding.kind in {1,2} and import_veneers:
            effect = import_veneers.get(binding.host_address)
            if effect is not None:
                binding = replace(binding,veneer_r12=effect)
        terminal_kind = {1: 5, 2: 6}.get(binding.kind)
        if terminal_kind is not None and (terminal_kind, binding.target) in source_roles:
            binding = replace(binding, kind=terminal_kind)
        if binding.dynamic_target or (binding.kind, binding.target) in source_roles:
            bindings.append(binding)

    for symbol in sorted(references):
        item = image.entries_by_symbol.get(symbol)
        if item is None or item.function_id == function_id:
            continue
        target = item.guest_address | (1 if item.isa == 2 else 0)
        append_if_admitted(SrTargetIntercept(
            item.host_address, item.guest_address,
            SR_FUNCTION_INTERCEPT_FUNCTION, target,
            patch_continuation=item.symbol.startswith('sr_fc_'),
        ))
    # Overlapping source owners can enter an opaque callee by fallthrough or
    # a local branch, without referencing its separately emitted symbol. Trap
    # the active body's exact instruction boundary as well as external entries.
    isa = 2 if packet['source_isa'] == 'thumb' else 1
    low = bisect_right(source, candidate.entry, key=lambda item: item.guest_address & ~1)
    high = bisect_left(source, candidate.entry + candidate.code_size,
                       key=lambda item: item.guest_address & ~1)
    decoded = {candidate.entry + item['offset'] for item in packet.get('instructions', ())}
    interior = [item for item in source[low:high]
                if item.isa == isa and item.intercept_kind in {1, 5}
                and (item.guest_address & ~1) in decoded
                and candidate.entry < (item.guest_address & ~1) < candidate.entry + candidate.code_size]
    if interior:
        if target_map is None:
            target_map = load_target_map_index(emit_library_dir)
        ranges = image.instruction_ranges(emit_library_dir, target_map).get(primary.symbol, ())
        by_guest = {}
        for start, end, guest in ranges:
            if guest not in by_guest or start < by_guest[guest][0]:
                by_guest[guest] = start, end
        for item in interior:
            guest = item.guest_address & ~1
            extent = by_guest.get(guest)
            if extent is None:
                raise InputError('SR_FUNCTION_TARGET_BINDING: interior source entry has no exact instruction boundary')
            bindings.append(SrTargetIntercept(
                primary.host_address + extent[0], guest, item.intercept_kind,
                item.target, patch_continuation=True))
    for boundary in boundaries:
        if boundary.stub_symbol not in references:
            continue
        append_if_admitted(SrTargetIntercept(
            image.symbol_address(boundary.stub_symbol),
            boundary.target & ~1,
            boundary.intercept_kind,
            boundary.target,
        ))
    for symbol in ("sr_dispatch_call", "sr_dispatch_jump"):
        if symbol not in references:
            continue
        bindings.append(SrTargetIntercept(
            image.symbol_address(symbol), 0,
            SR_FUNCTION_INTERCEPT_FUNCTION, 0,
            dynamic_target=True,
        ))

    instruction_by_offset = {
        int(item["offset"]): item for item in packet.get("instructions", ())
    }
    svc_returns = None
    for transfer in transfers:
        if transfer.owner_symbol != primary.symbol:
            raise InputError("SR_FUNCTION_TARGET_BINDING: transfer owner differs")
        if transfer.transfer == "resume":
            # This needs a live catch activation, absent in an isolated B3
            # function. Fail before coverage work, rather than hours later at
            # an intentionally unbound trap. Preserve these owners' baseline
            # translation before freezing an optimization's changed cohort.
            raise InputError('SR_FUNCTION_TARGET_BINDING: live_unwind_context_required; '
                             'preserve the runtime owner baseline before planning')
        if transfer.transfer == "svc":
            if "sr_svc" not in references:
                raise InputError("SR_FUNCTION_TARGET_BINDING: SVC target is absent")
            resume = transfer.guest_pc + transfer.source_size
            source_item = source_svc_sites.get(transfer.guest_pc)
            if source_item is None:
                raise InputError("SR_FUNCTION_TARGET_BINDING: SVC source site is absent")
            if transfer.source_size != (4 if source_item.isa == 1 else 2):
                raise InputError("SR_FUNCTION_TARGET_BINDING: SVC source size differs")
            if source_item.isa != 1:
                resume |= 1
            if svc_returns is None:
                # Coverage counters shift an instrumented image's code, so the
                # product map's offset does not locate its `bl sr_svc` return.
                # Each image's own instruction map does, product or coverage.
                if target_map is None:
                    target_map = load_target_map_index(emit_library_dir)
                svc_returns = {}
                for _, end, guest in image.instruction_ranges(
                        emit_library_dir, target_map).get(primary.symbol, ()):
                    svc_returns[guest] = max(end, svc_returns.get(guest, 0))
            if transfer.guest_pc not in svc_returns:
                raise InputError("SR_FUNCTION_TARGET_BINDING: SVC host site is absent")
            bindings.append(SrTargetIntercept(
                image.symbol_address("sr_svc"), transfer.guest_pc,
                SR_FUNCTION_INTERCEPT_SVC, transfer.guest_pc,
                resume_address=resume,
                caller_return_address=primary.host_address + svc_returns[transfer.guest_pc],
            ))
            continue
        offset = transfer.guest_pc - candidate.entry
        instruction = instruction_by_offset.get(offset)
        labels = {
            str(operand.get("label", ""))
            for operand in (() if instruction is None else instruction.get("operands", ()))
            if operand.get("type") == "target" and operand.get("label")
        }
        if len(labels) != 1:
            raise InputError("SR_FUNCTION_TARGET_BINDING: setjmp target is ambiguous")
        if "sr_setjmp" not in references:
            raise InputError("SR_FUNCTION_TARGET_BINDING: setjmp runtime target is absent")
        resolution = resolve_target_boundary(prelinked_dir, labels.pop())
        if resolution is None:
            raise InputError("SR_FUNCTION_TARGET_BINDING: setjmp target is weak-absent")
        kind, target = resolution
        append_if_admitted(SrTargetIntercept(
            image.symbol_address("sr_setjmp"), target & ~1, kind, target,
        ))
    ordered = tuple(sorted(
        bindings, key=lambda item: (item.host_address, item.caller_return_address),
    ))
    if len({(item.host_address, item.caller_return_address) for item in ordered}) != len(ordered):
        raise InputError("SR_FUNCTION_TARGET_BINDING: target traps are aliased")
    return primary.host_address, ordered


def has_dynamic_stack_adjustment(packet):
    """Recognize register-derived ADD/SUB updates to SP before execution."""
    for instruction in packet.get('instructions', ()):
        mnemonic = str(instruction.get('mnemonic', '')).lower()
        operands = instruction.get('operands', ())
        if (not mnemonic.startswith(('add', 'sub')) or not operands
                or operands[0].get('name') != 'sp'):
            continue
        literal = (len(operands) in (2, 3)
            and (len(operands) == 2 or operands[1].get('name') == 'sp')
            and operands[-1].get('type') == 'immediate')
        if not literal:
            return True
    return False


ENTRY_ARGUMENT_CLOBBERS = ('r0', 'r1', 'r2', 'r3', 'r12', 'lr')
CONDITION_SUFFIXES = ('eq', 'ne', 'cs', 'hs', 'cc', 'lo', 'mi', 'pl', 'vs', 'vc',
                      'hi', 'ls', 'ge', 'lt', 'gt', 'le')
ORIGIN_ALU = re.compile(r'(add|adc|sub|sbc|rsb|rsc|lsl|lsr|asr|ror|rrx|and|orr|orn|eor|bic|'
                        r'mul|mla|mls|[us]bfx|[us]xt[bh]|[us]xta[bh]|clz|rev|rev16|revsh|rbit|'
                        r'bfi|bfc|movt|neg|mvn|sdiv|udiv)s?')


def _split_condition(mnemonic):
    """Split a decoded A32/T32 mnemonic into its base and whether it is predicated."""
    base = mnemonic.lower().split('.')[0]
    for suffix in CONDITION_SUFFIXES:
        stem = base[:-2]
        if base.endswith(suffix) and stem and (
                stem in ('b', 'bl', 'blx', 'bx') or ORIGIN_ALU.fullmatch(stem)
                or stem.startswith(('mov', 'ldr', 'str', 'pop', 'push', 'ldm', 'stm', 'cmp',
                                    'cmn', 'tst', 'teq'))):
            return stem, True
    return base, False


def entry_r0_sized_stack(packet, step_limit=200_000):
    """Prove that entry r0 reaches a register-sized SP allocation, before execution.

    Every bounded fixture places an object pointer in r0 and small scalars in
    r1-r3, so `sub sp, sp, rX` sized by r0 can never fit the stack fixture
    (e.g. a leading `unsigned n` sizing a VLA). Forward dataflow tracks the
    origins of every core register and every frame slot addressed through an
    entry-SP-relative SP or FP. Unmodeled writers mark their registers unknown.
    A miss leaves the fixture unchanged, so admission still stops visibly; an
    over-approximation makes r0 small, which a pointer use faults on both sides.
    """
    instructions = packet.get('instructions', ())
    by_offset = {item.get('offset'): index for index, item in enumerate(instructions)}
    unknown = frozenset({'other'})

    def name(operand):
        value = operand.get('name')
        return {'ip': 'r12', **CORE_ALIASES}.get(value, value)

    states = {0: {**{('reg', f'r{n}'): frozenset({f'a{n}'}) for n in range(4)}, 'sp': 0}}
    work = [0]
    steps = 0
    while work:
        steps += 1
        if steps > step_limit:
            return False
        index = work.pop()
        state = dict(states[index])
        item = instructions[index]
        mnemonic, predicated = _split_condition(str(item.get('mnemonic', '')))
        operands = item.get('operands', ())
        pending_call = state.pop('pending_call', False)
        following = [index + 1] if index + 1 < len(instructions) else []

        def origins(operand):
            if operand.get('type') != 'register':
                return frozenset({'const'})
            return state.get(('reg', name(operand)), unknown)

        def write(register, value):
            if register in ('pc', 'sp'):
                return
            key = ('reg', register)
            state[key] = value | state.get(key, frozenset()) if predicated else value
            if register == 'r11':
                state['fp'] = 'dyn' if predicated else None

        def frame(memory):
            base = {'ip': 'r12', **CORE_ALIASES}.get(memory.get('base'), memory.get('base'))
            anchor = state.get('sp') if base == 'sp' else state.get('fp') if base == 'r11' else None
            if memory.get('index') is not None or type(anchor) is not int:
                return None
            return anchor + int(memory.get('displacement', 0))

        def call():
            for register in ENTRY_ARGUMENT_CLOBBERS:
                state[('reg', register)] = frozenset({'call'})

        registers = [name(operand) for operand in operands if operand.get('type') == 'register']
        memory = next((operand for operand in operands if operand.get('type') == 'memory'), None)
        if mnemonic in ('push', 'pop', 'vpush', 'vpop'):
            width = 8 if mnemonic.startswith('v') and registers and registers[0].startswith('d') else 4
            sp = state.get('sp')
            if mnemonic == 'push' and type(sp) is int:
                sp -= 4 * len(registers)
                for slot, register in enumerate(registers):
                    state[('slot', sp + 4 * slot)] = state.get(('reg', register), unknown)
            elif mnemonic == 'pop':
                for slot, register in enumerate(registers):
                    write(register, state.get(('slot', sp + 4 * slot), unknown)
                          if type(sp) is int else unknown)
                if type(sp) is int:
                    sp += 4 * len(registers)
                if 'pc' in registers and not predicated:
                    following = []
            elif type(sp) is int:
                sp += (-width if mnemonic == 'vpush' else width) * len(registers)
            state['sp'] = sp
        elif mnemonic in ('mov', 'movw', 'mvn') and len(operands) == 2 and operands[0].get('type') == 'register':
            destination = name(operands[0])
            if destination == 'r11' and registers[1:] == ['sp']:
                state['fp'] = state.get('sp') if not predicated else 'dyn'
            elif destination == 'sp':
                state['sp'] = 'dyn'
            elif destination == 'lr' and registers[1:] == ['pc']:
                state['pending_call'] = True
            elif destination == 'pc':
                if pending_call:
                    call()
                elif not predicated:
                    following = []
            else:
                write(destination, origins(operands[1]) if mnemonic != 'movw' else frozenset({'const'}))
        elif ORIGIN_ALU.fullmatch(mnemonic) and operands and operands[0].get('type') == 'register':
            destination = name(operands[0])
            sources = operands[1:] if len(operands) > 2 or mnemonic not in ('add', 'adds', 'sub', 'subs') else operands
            source_registers = [name(operand) for operand in sources if operand.get('type') == 'register']
            values = [name(operand) for operand in sources
                      if operand.get('type') == 'register' and name(operand) != 'sp']
            immediate = next((operand.get('value') for operand in sources
                              if operand.get('type') == 'immediate'), None)
            from_sp = 'sp' in source_registers
            if destination == 'sp':
                sp = state.get('sp')
                if from_sp and not values and type(sp) is int and type(immediate) is int \
                        and mnemonic.startswith(('add', 'sub')) and not predicated:
                    state['sp'] = sp + (immediate if mnemonic.startswith('add') else -immediate)
                elif from_sp and values and any(
                        'a0' in state.get(('reg', register), unknown) for register in values):
                    return True
                else:
                    state['sp'] = 'dyn'
            elif destination == 'r11' and from_sp and not values and type(immediate) is int \
                    and mnemonic.startswith(('add', 'sub')):
                sp = state.get('sp')
                state['fp'] = ('dyn' if predicated or type(sp) is not int
                               else sp + (immediate if mnemonic.startswith('add') else -immediate))
            else:
                value = frozenset().union(*(state.get(('reg', register), unknown) for register in values)) \
                    if values else frozenset({'const'})
                if from_sp:
                    value |= frozenset({'stack-address'})
                if mnemonic in ('movt', 'bfi', 'bfc'):
                    value |= state.get(('reg', destination), unknown)
                write(destination, value)
        elif mnemonic.startswith('ldr') and memory is not None and registers:
            offset = frame(memory)
            if 'pc' in registers[:1]:
                if pending_call:
                    call()
                elif not predicated:
                    following = []
            else:
                for slot, register in enumerate(registers[:2] if mnemonic.startswith('ldrd') else registers[:1]):
                    write(register, state.get(('slot', offset + 4 * slot), unknown)
                          if offset is not None else frozenset({'memory'}))
            if item.get('writeback') and memory.get('base') == 'sp':
                state['sp'] = 'dyn'
        elif mnemonic.startswith('str') and memory is not None and registers:
            offset = frame(memory)
            if offset is not None:
                for slot, register in enumerate(registers[:2] if mnemonic.startswith('strd') else registers[:1]):
                    key = ('slot', offset + 4 * slot)
                    value = state.get(('reg', register), unknown)
                    state[key] = value | state.get(key, frozenset()) if predicated else value
            if item.get('writeback') and memory.get('base') == 'sp':
                state['sp'] = 'dyn'
        elif mnemonic in ('bl', 'blx'):
            call()
        elif mnemonic == 'bx':
            if pending_call:
                call()
            elif not predicated:
                following = []
        elif mnemonic in ('b', 'cbz', 'cbnz'):
            label = next((operand.get('label') for operand in operands if operand.get('type') == 'target'), '')
            target = re.fullmatch(r'\.Lsrc_([0-9a-fA-F]+)', label or '')
            successor = by_offset.get(int(target[1], 16)) if target else None
            following = ([successor] if successor is not None else []) + (
                following if predicated or mnemonic != 'b' else [])
        else:
            written = {({'ip': 'r12', **CORE_ALIASES}.get(value, value))
                       for value in item.get('registers_written', ())}
            if 'sp' in written:
                state['sp'] = 'dyn'
            if 'pc' in written and not predicated:
                following = []
            for register in written - {'sp', 'pc'}:
                if re.fullmatch(r'r\d+|lr', register):
                    write(register, unknown)
        for successor in following:
            previous = states.get(successor)
            if previous is None:
                states[successor] = state
                work.append(successor)
                continue
            merged = dict(previous)
            for key, value in state.items():
                if key in ('sp', 'fp'):
                    if merged.get(key) != value:
                        merged[key] = 'dyn'
                elif key != 'pending_call':
                    merged[key] = merged.get(key, frozenset()) | value
            if merged != previous:
                states[successor] = merged
                work.append(successor)
    return False


def has_copy_range_loop(packet):
    """Find copy loops that step a pointer until it equals a separate end."""
    instructions = packet.get('instructions', ())
    offsets = [item['offset'] for item in instructions]
    copies = []
    for index, item in enumerate(instructions):
        operands = item.get('operands', ())
        if (item['mnemonic'].lower().removesuffix('.w') in ('bl', 'blx') and operands
                and operands[0].get('label') in COPY_BOUNDARIES):
            copies.append(index)
    if not copies:
        return False

    def register(operand):
        name = operand.get('name')
        return CORE_ALIASES.get(name, name) if operand.get('type') == 'register' else None

    compare = None
    for index, item in enumerate(instructions):
        operands = item.get('operands', ())
        mnemonic = item['mnemonic'].lower().removesuffix('.w').removesuffix('.n')
        if mnemonic == 'bne' and compare is not None and operands:
            target = re.fullmatch(r'\.Lsrc_([0-9a-fA-F]+)', operands[0].get('label', ''))
            if target:
                offset = int(target[1], 16)
                start = bisect_left(offsets, offset, hi=compare)
                copy = bisect_left(copies, start)
                if (start < compare and offsets[start] == offset
                        and copy < len(copies) and copies[copy] < compare):
                    left, right = map(register, instructions[compare]['operands'])
                    if left != right and {left, right} <= CALLEE_SAVED_CORE:
                        writes = defaultdict(list)
                        for member in instructions[start:index]:
                            for name in member.get('registers_written', ()):
                                writes[CORE_ALIASES.get(name, name)].append(member)
                        for cursor, end in ((left, right), (right, left)):
                            if writes[end] or len(writes[cursor]) != 1:
                                continue
                            step = writes[cursor][0]
                            args = step.get('operands', ())
                            if (step['mnemonic'].lower().removesuffix('.w') in ('add', 'sub')
                                    and len(args) in (2, 3) and register(args[0]) == cursor
                                    and (len(args) == 2 or register(args[1]) == cursor)
                                    and (register(args[-1]) not in (None, cursor, end)
                                         or (args[-1].get('type') == 'immediate'
                                             and args[-1].get('value', 0) != 0))):
                                return True
        if mnemonic == 'cmp' and len(operands) == 2:
            compare = index
        elif (mnemonic.startswith(('b', 'cb'))
              or {'cpsr', 'apsr', 'apsr_nzcv'} & set(item.get('registers_written', ()))):
            compare = None
    return False


def has_loaded_bound_call_loop(packet):
    """Find backedges tested against a memory load after a call in the loop."""
    offsets = set()
    last_call = None
    loaded_registers = set()
    compares_loaded_value = False
    for item in packet.get('instructions', ()):
        offset = item['offset']
        mnemonic = item['mnemonic'].lower().split('.')[0]
        operands = item.get('operands', ())
        writes = {CORE_ALIASES.get(name, name) for name in item.get('registers_written', ())}
        if mnemonic in LOOP_CONDITIONS and operands and last_call is not None and compares_loaded_value:
            label = operands[-1].get('label', '')
            target = re.fullmatch(r'\.Lsrc_([0-9a-fA-F]+)', label)
            if target and (start := int(target[1], 16)) in offsets and start <= last_call:
                return True
        if mnemonic in ('bl', 'blx'):
            last_call = offset
            loaded_registers.clear()
        else:
            loaded_registers.difference_update(writes)
            if mnemonic in ('ldr', 'ldrh', 'ldrb', 'ldrsh', 'ldrsb') and len(operands) == 2:
                destination = operands[0].get('name')
                if (operands[0].get('type') == 'register' and operands[1].get('type') == 'memory'
                        and operands[1].get('base') not in (None, 'pc')):
                    loaded_registers.add(CORE_ALIASES.get(destination, destination))
        if mnemonic == 'cmp':
            compares_loaded_value = any(CORE_ALIASES.get(name, name) in loaded_registers
                                        for name in (operand.get('name') for operand in operands))
        elif mnemonic.startswith(('b', 'cb')) or {'cpsr', 'apsr', 'apsr_nzcv'} & writes:
            compares_loaded_value = False
        offsets.add(offset)
    return False


def function_input_policy(policy, packet):
    """Predeclared fixture selection, independent of execution outcomes.

    The FP-aware policy bounds object/argument inputs for decoded floating-point
    bodies: arbitrary memory bits can otherwise make angle-wrap additions stop
    advancing. It also bounds every function whose decoded body derives an SP
    adjustment from a register. Broad scalar edges can otherwise turn an input
    count into an out-of-fixture dynamic allocation before equivalence is
    observed. Copy loops that stop at pointer equality need compatible range
    endpoints, which independently seeded object bytes cannot provide. Loops
    with calls and a reloaded memory bound likewise need a bounded fixture:
    seed data would otherwise turn destructors and similar loops into billions
    of boundary events. Other integer bodies retain mixed broad/bounded exploration,
    including signed count exits. Classification precedes execution; no
    owner/PC list or observed success chooses a profile. Existing profiles/ABI
    remain unchanged.
    """
    if policy in OBJECT_MIXED_INPUT_POLICIES:
        floating = any(re.search(r'(?:^|\.)f(?:16|32|64)(?:\.|$)',
                                 str(item.get('mnemonic', '')).lower())
                       for item in packet.get('instructions', ()))
        if (floating or has_dynamic_stack_adjustment(packet)
                or (policy != FP_MIXED_INPUT_POLICY and has_copy_range_loop(packet))
                or (policy == LOOP_MIXED_INPUT_POLICY and has_loaded_bound_call_loop(packet))):
            return 'bounded-arguments-v1'
        return 'mixed-arguments-v1'
    return policy


def batch_input_profile(policy, vector_seed):
    """Resolve only the seed coordinate after the per-owner static decision."""
    if policy in OBJECT_MIXED_INPUT_POLICIES:
        raise InputError('SR_FUNCTION_INPUT: unresolved static fixture policy')
    if policy == 'mixed-arguments-v1':
        return 'bounded-arguments-v1' if vector_seed & (1 << 63) else 'seeded'
    return policy


def prelinked_relocation_slices(prelinked_dir):
    """Index loader-owned bytes by source fixture page."""
    slices = defaultdict(set)
    for image in read_json(prelinked_dir / 'sr-c2-summary.json')['images']:
        library, base = image['library'], image['guest_base']
        with gzip.open(prelinked_dir / f'{library}.relocations.jsonl.gz', 'rt') as audit:
            for line in audit:
                record = json.loads(line)
                offset = record.get('offset')
                if (record.get('library') != library or type(offset) is not int
                        or not 0 <= base + offset <= 0xffff_fffc):
                    raise InputError('SR_COVERAGE_RELOCATIONS: invalid loader offset')
                start = base + offset
                end = start + 4
                while start < end:
                    page = start & ~4095
                    stop = min(end, page + 4096)
                    slices[page].add((start - page, stop - page))
                    start = stop
    return {page: tuple(sorted(ranges)) for page, ranges in slices.items()}


def coverage_variant_pages(pages, function_entry, variant, relocation_slices=None):
    """Apply one deterministic writable-data variant to a complete input.

    Worker-style functions can depend on mutable process state that arguments
    and abstract call returns cannot reach. Variant zero preserves the source
    image. Later variants zero mutable bytes in one writable, non-executable
    page, ordered by distance from the function and then address. Loader-owned
    relocations retain the bindings used by the target thunks.
    """
    if variant == 0:
        return pages
    candidates = sorted(
        (page for page in pages
         if page.contents is not None
         and page.permissions & SR_FUNCTION_PAGE_WRITE
         and not page.permissions & SR_FUNCTION_PAGE_EXECUTE),
        key=lambda page: (abs(page.guest_address - function_entry), page.guest_address),
    )
    if variant > len(candidates):
        return pages
    selected = candidates[variant - 1]
    contents = bytearray(selected.byte_count)
    for start, stop in (relocation_slices or {}).get(selected.guest_address, ()):
        contents[start:stop] = selected.contents[start:stop]
    return tuple(
        replace(page, contents=bytes(contents)) if page is selected else page
        for page in pages
    )


def coverage_attempt_bytes(template, reusable, batch, input_profile, relocation_slices=None):
    if batch.writable_page_variant == 0:
        update_function_batch_coordinates(
            reusable,
            vector_seed=batch.vector_seed,
            first_vector_index=batch.first_vector_index,
            vector_count=batch.vector_count,
            input_profile=batch_input_profile(input_profile, batch.vector_seed),
        )
        return reusable
    varied = replace(
        template,
        vector_seed=batch.vector_seed,
        first_vector_index=batch.first_vector_index,
        vector_count=batch.vector_count,
        input_profile=batch_input_profile(input_profile, batch.vector_seed),
        pages=coverage_variant_pages(
            template.pages, template.function_entry, batch.writable_page_variant,
            relocation_slices),
    )
    return bytearray(encode_function_batch(varied))


def coverage_snapshot_event_limit(pages, comparison_limit, budget_mib):
    """Bound bytes examined by the source oracle per guide vector."""
    if type(budget_mib) is not int or budget_mib <= 0:
        raise InputError('SR_FUNCTION_PILOT: coverage snapshot budget must be positive MiB')
    writable_bytes = sum(page.byte_count for page in pages
                         if not page.guard and page.permissions & SR_FUNCTION_PAGE_WRITE)
    budget_bytes = budget_mib * 1024**2
    # A completed vector can take a final fault snapshot after its last event.
    scan_limit = budget_bytes // writable_bytes - 1 if writable_bytes else comparison_limit
    if scan_limit < 1:
        raise InputError('SR_FUNCTION_PILOT: coverage budget cannot scan the writable fixture twice')
    return min(comparison_limit, scan_limit), writable_bytes


def fixed_call_loop_events(packet):
    """Bound guide events for a single call loop with a literal trip count.

    Match a callee-saved counter initialized before the loop and incremented
    once before an equality test. A single forward entry branch may skip
    early loop instructions, but it must still execute the increment and test.
    """
    instructions = packet.get('instructions', ())
    if not instructions:
        return 0
    names = [item['mnemonic'].lower().split('.')[0] for item in instructions]
    writes = [{CORE_ALIASES.get(name, name) for name in item.get('registers_written', ())}
              for item in instructions]
    transfers = [index for index, registers in enumerate(writes) if 'pc' in registers]
    returns = packet.get('extraction_evidence', {}).get('control_exit_summary', {}).get(
        'return_instruction_offsets', ())
    latches = [i for i in transfers if names[i] == 'bne']
    calls = [i for i in transfers if names[i] in ('bl', 'blx')]
    entries = [i for i in transfers if names[i] == 'b']
    if (any(re.fullmatch(r'it[te]{0,3}', name) for name in names)
            or len(latches) != 1 or not calls or len(entries) > 1
            or returns != [instructions[-1]['offset']]
            or set(transfers) != {*latches, *calls, *entries, len(instructions) - 1}):
        return 0
    by_offset = {item['offset']: i for i, item in enumerate(instructions)}

    def local_target(i):
        operands = instructions[i].get('operands', ())
        label = operands[0].get('label', '') if len(operands) == 1 else ''
        match = re.fullmatch(r'\.Lsrc_([0-9a-fA-F]+)', label)
        return by_offset.get(int(match[1], 16), -1) if match else -1

    latch = latches[0]
    head = local_target(latch)
    if not 0 < head <= calls[0] <= calls[-1] < latch:
        return 0
    if any(len(instructions[i].get('operands', ())) != 1
           or not instructions[i]['operands'][0].get('label')
           or local_target(i) >= 0 for i in calls):
        return 0
    compare = next((i for i in range(latch - 1, head - 1, -1)
                    if writes[i] & {'cpsr', 'apsr', 'apsr_nzcv'}), -1)
    if compare < head or names[compare] != 'cmp':
        return 0

    def register(operand):
        name = operand.get('name')
        return CORE_ALIASES.get(name, name) if operand.get('type') == 'register' else None

    def immediate(operand):
        value = operand.get('value')
        return value if operand.get('type') == 'immediate' and type(value) is int else -1

    args = instructions[compare].get('operands', ())
    if len(args) != 2 or (counter := register(args[0])) not in CALLEE_SAVED_CORE:
        return 0
    end = immediate(args[1])
    init = [i for i in range(head) if counter in writes[i]]
    step = [i for i in range(head, latch) if counter in writes[i]]
    if len(init) != 1 or len(step) != 1:
        return 0
    init, step = init[0], step[0]
    if names[init] != 'mov' or names[step] != 'add' or step >= compare:
        return 0
    args = instructions[init]['operands']
    if len(args) != 2 or register(args[0]) != counter:
        return 0
    start = immediate(args[1])
    args = instructions[step]['operands']
    if (len(args) != 3 or any(register(op) != counter for op in args[:2])
            or immediate(args[2]) != 1 or not 0 <= start < end <= 0xffff_ffff):
        return 0
    if entries and not init < entries[0] < head <= local_target(entries[0]) <= step:
        return 0
    return (end - start) * len(calls) + 1


def screen_math_input(context, key, batch, encoded, output, state, attempt):
    constraints = context.get('math_constraints', {}).get(key, ())
    if not constraints:
        return None
    from armport.sr_math_input_contracts import inadmissible_return, MATH_INPUT_POLICY
    violation = inadmissible_return(context['math_generator'], constraints, batch)
    if violation is None:
        return None
    rejected = output/'math-input-rejections'
    retained = retain_rejected_coverage_input(rejected, attempt, encoded,
        state.setdefault('math_rejection_templates', {}))
    write_json(rejected/f'b{attempt:05d}.json', dict(policy=MATH_INPUT_POLICY,
        decision='REJECTED_INPUT', stage='pre_execution', exact_pcs_promoted=0,
        vector_seed=batch.vector_seed, first_vector_index=batch.first_vector_index,
        vector_count=batch.vector_count,
        writable_page_variant=batch.writable_page_variant, **violation, **retained))
    return SrCoverageUnavailable(None, 'abstract-math-return-contract')


def active_native_owners(context, library, owner):
    index = context.get('native_helpers')
    return index.owners(library, owner) if index is not None else (owner,)


def composed_source_intercepts(context, library, owners):
    return context['source_index'].for_functions(tuple(
        (owner, context['candidates'][(library, owner)].entry, context['packets'][owner])
        for owner in owners))


def composed_call_returns(context, library, owners):
    from armport.sr_b3 import SYNTHETIC_CALL_LINK_POLICY
    policy = context.get('input_contract', {}).get('synthetic_call_link_policy')
    if policy not in (None, SYNTHETIC_CALL_LINK_POLICY):
        raise InputError('SR_FUNCTION_CALL_RETURNS: unsupported synthetic-link policy')
    return tuple(sorted({address for owner in owners for address in source_call_returns(
        context['candidates'][(library, owner)], context['packets'][owner],
        synthetic_call_links=policy == SYNTHETIC_CALL_LINK_POLICY)}))


def composed_target_bindings(context, image, library, root, owners, source, prelinked, emit):
    image.configure(root, native_owners=owners)
    bindings = {}
    source_roles = (source.roles if isinstance(source, NativeIntercepts) else
                        {(item.intercept_kind, item.target) for item in source})
    source_svc_sites = (source.svc_sites if isinstance(source, NativeIntercepts) else
                        {item.guest_address & ~1: item for item in source
                         if item.intercept_kind == SR_FUNCTION_INTERCEPT_SVC})
    references = context.setdefault('native_reference_index', {})
    native_targets = {entry.guest_address | int(entry.isa == 2)
        for owner in owners for entry in image.entries_by_function[owner]}
    for owner in owners:
        key = (library, owner)
        if key not in references:
            references[key] = load_target_references(emit, image.primary_by_function[owner].symbol)
        veneers = None
        if context.get('import_veneers') is not None:
            effects = context['import_veneers'].for_owner(library,context['candidates'][key],context['packets'][owner])
            veneers = {image.symbol_address(b.stub_symbol):effects[b.boundary_symbol]
                       for b in context['target_boundaries'][library]
                       if b.boundary_symbol in effects and b.stub_symbol in references[key]}
        _, items = target_bindings(image, context['candidates'][(library, owner)],
            context['packets'][owner], source, context['target_boundaries'][library],
            context['target_maps'][library].transfers.get(owner, ()), prelinked, emit,
            references=references[key], source_roles=source_roles, source_svc_sites=source_svc_sites,
            import_veneers=veneers, target_map=context['target_maps'][library])
        for item in items:
            key = (item.host_address, item.caller_return_address)
            if key in bindings and bindings[key] != item:
                raise InputError('SR_NATIVE_HELPERS: target trap roles conflict')
            bindings[key] = item
        # A PLT/G2G thunk can name a composed owner just like a direct sr_f_
        # call. Its source interception was intentionally removed so the real
        # helper executes; forward the target thunk to that same exact entry.
        for boundary in context['target_boundaries'][library]:
            if (boundary.stub_symbol not in references[(library, owner)]
                    or boundary.intercept_kind != SR_FUNCTION_INTERCEPT_FUNCTION
                    or boundary.target not in native_targets
                    or (boundary.intercept_kind, boundary.target) in source_roles):
                continue
            address = image.symbol_address(boundary.stub_symbol)
            item = SrTargetIntercept(address, boundary.target & ~1, 1, boundary.target,
                native_thunk=True, veneer_r12=None if veneers is None else veneers.get(address))
            key = (address, 0)
            if key in bindings and bindings[key] != item:
                raise InputError('SR_NATIVE_HELPERS: native thunk roles conflict')
            bindings[key] = item
    native_entries = ()
    if (context.get('native_helpers') is not None or
            context.get('input_contract', {}).get('self_entry_policy') == SELF_ENTRY_POLICY):
        native_entries = tuple(sorted((SrTargetNativeEntry(
            entry.host_address, entry.guest_address & ~1, entry.isa)
            for owner in owners for entry in image.entries_by_function[owner]),
            key=lambda item: (item.guest_address, item.isa)))
    return (image.primary_by_function[root].host_address,
            tuple(bindings[key] for key in sorted(bindings)), native_entries)


def compare_batches(reference, actual, *, batch=None, source_isas=None, contract_usage=None,
                    observation=None) -> int:
    return compare_function_batches(reference,actual,batch=batch,source_isas=source_isas,
                                    contract_usage=contract_usage,observation=observation)


def check_coverage_result(result, batch, encoded, output: Path, state: dict[str, Any], *, failure_context=None) -> None:
    """Retain the first exact preparation failure instead of losing its ABI status."""
    if result.status == 0 and result.vector_runs == batch.vector_count:
        return
    details = {
        "stage": "coverage_target", "status": result.status,
        "vector_runs": result.vector_runs, "expected_vectors": batch.vector_count,
        "failure_vector_index": result.failure_vector_index,
        "vector_seed": batch.vector_seed, "first_vector_index": batch.first_vector_index,
        "writable_page_variant": batch.writable_page_variant,
    }
    state["target_failure"] = details
    if failure_context is not None:
        details["failure_context"] = failure_context
    output.mkdir(parents=True, exist_ok=True)
    (output / "failure-coverage-input.bin").write_bytes(encoded)
    write_json(output / "failure-coverage.json", details)
    raise InputError(
        f"coverage target execution failed: status={result.status} "
        f"vectors={result.vector_runs}/{batch.vector_count}"
    )


def screen_coverage_resource_input(result, batch, encoded, output, state, client, *, attempt, failure_context=None):
    """Bound guide selection and independently reproduce resource failures.

    Source OK, framework errors, transport errors and unlike failures remain
    failed gates. Rejected bytes are retained; no partial coverage is promoted.
    """
    if result.status in (SR_FUNCTION_COVERAGE_BLOCK_BUDGET, SR_FUNCTION_COVERAGE_STACK_BUDGET):
        if not (0 <= result.vector_runs < batch.vector_count and
                result.failure_vector_index == batch.first_vector_index + result.vector_runs):
            check_coverage_result(result, batch, encoded, output, state, failure_context=failure_context)
        rejected = output / 'coverage-rejections'
        retained = retain_rejected_coverage_input(rejected, attempt, encoded,
            state.setdefault('coverage_rejection_templates', {}))
        reason = ('local-coverage-stack-budget' if result.status == SR_FUNCTION_COVERAGE_STACK_BUDGET
                  else 'local-coverage-block-budget')
        write_json(rejected / f'b{attempt:05d}.json', dict(
            policy='original-arm-resource-scalar-edge-guide-budgets-v9',
            decision='REJECTED_INPUT', reason=reason,
            status=result.status, cpu_budget_us=COVERAGE_CPU_BUDGET_US,
            block_visits_per_batch=SR_COVERAGE_BLOCK_BUDGET,
            stack_reserve_bytes=4096,
            vector_runs=result.vector_runs, failure_vector_index=result.failure_vector_index,
            vector_seed=batch.vector_seed, first_vector_index=batch.first_vector_index,
            vector_count=batch.vector_count,
            writable_page_variant=batch.writable_page_variant,
            exact_pcs_promoted=0, **retained))
        return SrCoverageUnavailable(result.status, reason=reason)
    if result.status not in (5, 6):
        check_coverage_result(result, batch, encoded, output, state, failure_context=failure_context)
        return None
    try:
        source, hit, seconds = client.execute(bytes(encoded),
            run_label=f'sr-b3-guide-admission-{attempt}', force_fresh=True,
            recover_missing_job=True)
    except InputError as exc:
        context = dict(failure_context or {},source_error_type=type(exc).__name__,source_error=str(exc))
        check_coverage_result(result,batch,encoded,output,state,failure_context=context)
    matched = (not hit and source.status == result.status
               and source.vector_runs == result.vector_runs
               and 0 <= source.vector_runs < batch.vector_count
               and source.failure_vector_index == result.failure_vector_index
               and source.failure_vector_index == batch.first_vector_index + source.vector_runs)
    if not matched:
        context = dict(failure_context or {},source_status=source.status,
                       source_vector_runs=source.vector_runs,source_failure_vector_index=source.failure_vector_index,
                       source_cache_hit=hit)
        check_coverage_result(result, batch, encoded, output, state, failure_context=context)
    rejected = output/'coverage-rejections'
    rejected.mkdir(parents=True,exist_ok=True)
    label = f'b{attempt:05d}'
    retained = retain_rejected_coverage_input(rejected,attempt,encoded,
        state.setdefault('coverage_rejection_templates',{}))
    write_json(rejected/f'{label}.json',dict(policy='original-arm-resource-input-admission-v2',
        source_confirmation='fresh-exact-input-missing-job-retry-3-v1',
        decision='REJECTED_INPUT',status=result.status,source_status=source.status,cache_hit=hit,
        source_seconds=seconds,vector_runs=source.vector_runs,failure_vector_index=source.failure_vector_index,
        vector_seed=batch.vector_seed,first_vector_index=batch.first_vector_index,
        vector_count=batch.vector_count,
        writable_page_variant=batch.writable_page_variant,
        exact_pcs_promoted=0,**retained))
    return SrCoverageUnavailable(result.status)


_coverage_worker_context: dict[str, Any] = {}
_coverage_worker_active: Any = None


def initialize_coverage_worker(context: dict[str, Any]) -> None:
    global _coverage_worker_context, _coverage_worker_active
    _coverage_worker_context = context
    _coverage_worker_active = None


def execute_coverage_worker(key: tuple[str, str], batch: SrCoverageInputBatch):
    """Reuse an inherited image/template; IPC carries coordinates, not image bytes.

    Each process exclusively owns its patch state, counters and native signal
    handlers. Only the current function is prepared; no later gate is started.
    """
    global _coverage_worker_active
    ctx = _coverage_worker_context
    if _coverage_worker_active is None or _coverage_worker_active[0] != key:
        library, function_id = key
        candidate = ctx["candidates"][key]
        packet = ctx["packets"][function_id]
        owners = active_native_owners(ctx, library, function_id)
        intercepts = composed_source_intercepts(ctx, library, owners)
        image = ctx["images"][library]
        entry, bindings, native_entries = composed_target_bindings(
            ctx, image, library, function_id, owners, intercepts,
            ctx['prelinked_dir'], ctx['specs'][library][2])
        template = build_real_batch(
            candidate, packet, pages=ctx["pages"], intercepts=intercepts,
            vector_seed=batch.vector_seed, first_vector_index=batch.first_vector_index,
            vector_count=batch.vector_count,
            max_events_per_vector=ctx['fixed_loop_event_limits'].get(function_id, ctx['max_events']),
            stack_bytes=ctx["stack_bytes"],
            input_profile=batch_input_profile(ctx["function_input_profiles"][function_id], batch.vector_seed),
            entry_argument_adapter=function_id in ctx["entry_argument_adapters"],
        )
        template = replace(template, call_returns=composed_call_returns(ctx, library, owners),
                           max_output_bytes=ctx['max_output_bytes'])
        counters = SrCoverageCounters(image.native_library, ctx["blocks"][key])
        _coverage_worker_active = (
            key, template, bytearray(encode_function_batch(template)),
            entry, bindings, counters, native_entries,
        )
    _, template, reusable, entry, bindings, counters, native_entries = _coverage_worker_active
    counters.reset()
    encoded = coverage_attempt_bytes(
        template, reusable, batch, ctx['function_input_profiles'][key[1]], ctx['relocation_slices'])
    result = ctx["runner"].execute(encoded, function_entry=entry, intercepts=bindings,
        native_entries=native_entries, coverage_cpu_budget_us=COVERAGE_CPU_BUDGET_US)
    return (result.status, result.vector_runs, result.failure_vector_index, counters.covered(),
            ctx["runner"].last_failure_context)


def is_cutoff(result, batch) -> bool:
    """A single-vector event-limit cutoff that recorded an event prefix."""
    return (result.status == SR_FUNCTION_EVENT_LIMIT and result.vector_runs == 0
            and batch.vector_count == 1 and result.failure_vector_index == batch.first_vector_index
            and bool(result.partial_events))


ENDLESS_INPUT_POLICY = 'seeded-fixture-then-event-prefix-v1'
ENDLESS_PREFIX_BATCHES = 4


def endless_retry_profile(input_profile, entry_argument_adapter) -> str | None:
    """The second fixture tried when no input of the first one terminates.

    A zeroed object and small arguments can hold a loop bound at zero for
    every input. Mixed policies already include the seeded fixture, and an
    r0-sized stack fits only the bounded one.
    """
    return 'seeded' if input_profile == 'bounded-arguments-v1' and not entry_argument_adapter else None


def endless_event_limit(reaches_limit: Callable[[int], bool], maximum: int) -> int:
    """Largest event limit an endless input still reaches; zero if none.

    An input that records n+1 events and then loops without another event is
    cut off at every limit up to n. Running both sides at n compares all n
    events without waiting for the loop.
    """
    if not reaches_limit(1):
        return 0
    low, high = 1, 2
    while high <= maximum and reaches_limit(high):
        low, high = high, high * 2
    high = min(high, maximum + 1)
    while high - low > 1:
        middle = (low + high) // 2
        if reaches_limit(middle):
            low = middle
        else:
            high = middle
    return low


def first_comparison_difference(reference, actual, *, batch=None, source_isas=None,
                                observation=None) -> dict[str, Any]:
    """Keep a bounded, hash-free diagnostic for the first failing field."""
    for expected, observed in zip(reference.results, actual.results):
        differences = compare_function_results(expected, observed, batch=batch, source_isas=source_isas,
                                               observation=observation)
        if differences:
            item = differences[0]
            diagnostic = {
                "vector_index": item.vector_index,
                "event_index": item.event_index,
                "field": item.field,
                "reference": repr(item.reference)[:512],
                "target": repr(item.target)[:512],
                "source_guest_pc": expected.final.guest_pc,
                "target_guest_pc": observed.final.guest_pc,
                "source_fault_address": expected.final.fault_guest_address,
                "target_fault_address": observed.final.fault_guest_address,
            }
            if item.field in {'memory_delta', 'final.memory_delta'}:
                from itertools import zip_longest
                for index, (left, right) in enumerate(zip_longest(item.reference, item.target)):
                    if left != right:
                        diagnostic['memory_difference'] = dict(
                            index=index, reference=left, target=right)
                        break
            return diagnostic
    cutoff = compare_cutoff_prefixes(reference, actual, observation=observation)
    if cutoff:
        item = cutoff[0]
        return {"vector_index": item.vector_index, "event_index": item.event_index,
                "field": "cutoff." + item.field, "reference": repr(item.reference)[:512],
                "target": repr(item.target)[:512]}
    return {"field": "batch_structure"}


def execute_remote_batches(
    executor: ThreadPoolExecutor,
    client: SrFunctionHttpClient,
    jobs: Sequence[tuple[bytes | Callable[[], bytes], str]],
    *,
    progress_callback: Callable[[int, int], object] | None = None,
    max_pending: int = 4,
    force_fresh: bool = False,
) -> tuple[tuple[Any, bool, float], ...]:
    """Execute bounded jobs in canonical order, materializing only one window.

    Factories reconstruct immutable batch templates without retaining a full
    source image for every coverage-selected vector.
    """

    outcomes: list[tuple[Any, bool, float] | None] = [None] * len(jobs)
    if type(max_pending) is not int or max_pending <= 0:
        raise InputError("SR_FUNCTION_PILOT: remote window must be positive")
    completed = 0
    if progress_callback is not None:
        progress_callback(0, len(jobs))
    # Bound submission lead, not merely thread count: one delayed recovery
    # must not let the other threads cycle hundreds of terminal jobs through
    # the worker's retention window before that job's result is recovered.
    for start in range(0, len(jobs), max_pending):
        futures = {}
        try:
            for index, (encoded, label) in enumerate(jobs[start:start + max_pending]):
                future = executor.submit(client.execute,
                    encoded() if callable(encoded) else encoded, run_label=label,
                    **({'force_fresh': True} if force_fresh else {}))
                futures[future] = start + index
            for future in as_completed(futures):
                outcomes[futures[future]] = future.result()
                completed += 1
                if progress_callback is not None:
                    progress_callback(completed, len(jobs))
        except BaseException:
            for pending in futures:
                pending.cancel()
            raise
    if any(item is None for item in outcomes):
        raise InputError("SR_FUNCTION_PILOT: remote result set is incomplete")
    return tuple(item for item in outcomes if item is not None)


def summarize_scope(*, start: int, planned: int, completed: int, stop_reason: str,
                    cohort_mode: str = "pilot", cohort_size: int = 300) -> dict[str, Any]:
    full = start == 0 and planned == cohort_size
    full_pilot = full and cohort_mode == "pilot"
    selected_completed = completed == planned and stop_reason == "completed"
    return {
        "scope": ("frozen_pilot" if full_pilot else "all_s_tier" if full else "diagnostic_slice"),
        "decision": "PASS" if selected_completed else "FAIL",
        "predeclared_pilot_completed": bool(full_pilot and selected_completed),
        "predeclared_cohort_completed": bool(full and selected_completed),
    }


_inherited_pilot_context: dict[str, Any] | None = None


def timed_call(timings, name, call, *args, **kwargs):
    started = time.monotonic()
    try:
        return call(*args,**kwargs)
    finally:
        timings[name] += time.monotonic()-started


# Setup section wall seconds measured on the DMTest UE3 canary (190 s total);
# "library" scales by each emission's map size. Unmeasured sections carry the
# remainder until setup_timings section_* values recalibrate them.
SETUP_SECTION_SECONDS = {'initialization cache binding': 10.0,
                         'packet index': 23.5, 'prelinked pages': 0.5, 'device capabilities': 20.0,
                         'native runner': 20.0, 'library': 67.0, 'source intercepts': 1.0,
                         'plan validation': 20.0, 'helpers and veneers': 20.0,
                         'environment binding': 15.0}
# Measured function execution rate (Warband canary/campaign, 8 remote workers).
FUNCTION_SECONDS_ESTIMATE = 0.5


def function_execution_eta(now, state, completed, total):
    """Estimate remaining execution from work performed in this invocation."""
    remaining = max(0, total - completed)
    if not remaining:
        return 0.0
    started = state.get('execution_started_at')
    measured = completed - state.get('restored_functions', 0)
    if started is None or measured <= 0 or now <= started:
        return None
    return (now - started) * remaining / measured


def setup_weights(args) -> list[tuple[str, float]]:
    """Ordered setup sections and their expected wall seconds."""
    libraries = [spec(raw) for raw in args.library]
    sizes = {}
    for name, _, emit, _, _ in libraries:
        try:
            sizes[name] = (emit / 'sr-map.jsonl.gz').stat().st_size
        except OSError:
            sizes[name] = 0
    total = sum(sizes.values()) or len(sizes) or 1
    weights = [(n, SETUP_SECTION_SECONDS[n]) for n in
               ('initialization cache binding', 'packet index', 'prelinked pages', 'device capabilities', 'native runner')]
    weights += [('library ' + name, SETUP_SECTION_SECONDS['library'] *
                 ((sizes[name] / total) if sum(sizes.values()) else 1 / len(sizes)))
                for name, *_ in libraries]
    weights += [(n, SETUP_SECTION_SECONDS[n]) for n in
                ('source intercepts', 'plan validation', 'helpers and veneers', 'environment binding')]
    return weights


def load_pilot_context(args, token: str, progress=None) -> dict[str, Any]:
    """Load/validate once; isolated function shards inherit this frozen context."""
    if _inherited_pilot_context is not None:
        return _inherited_pilot_context
    setup_timings = defaultdict(float)
    preparation_cache_hits = 0
    section = dict(name=None, started=time.monotonic())
    init_cache = None
    args.output_dir.mkdir(parents=True, exist_ok=True)

    def mark(name):
        # Close the previous named setup section and announce the next one.
        now = time.monotonic()
        if section['name'] is not None:
            elapsed = now - section['started']
            setup_timings['section_' + section['name'].replace(' ', '_') + '_seconds'] += elapsed
            print('sr-b3-phase event=end phase=setup/%s seconds=%.3f' %
                  (section['name'], elapsed), flush=True)
        section.update(name=name, started=now)
        write_json(args.output_dir/'setup-progress.json', dict(
            phase='setup/'+name if name else 'setup complete',
            setup_timings=dict(setup_timings),
            initialization_cache=init_cache.snapshot() if init_cache is not None else None))
        if progress is not None and name is not None:
            progress(name)
        if name is not None:
            print('sr-b3-phase event=start phase=setup/%s' % name, flush=True)

    mark('initialization cache binding')
    work_cache = BoundedWorkCache(args.cache,max_bytes=(args.cache_max_mib*1024**2
                                  if args.cache_max_mib is not None else None),
                                  reserve_bytes=args.cache_reserve_mib*1024**2)
    specs = [spec(raw) for raw in args.library]
    spec_by_library = {item[0]: item for item in specs}
    if len(spec_by_library) != len(specs):
        raise SystemExit("SR_FUNCTION_PILOT: duplicate library specification")
    init_policy = getattr(args, 'init_cache_read_policy', 'reuse')
    init_cache = InitializationCache(work_cache,
        initialization_inputs(args, specs, Path(__file__)) if init_policy != 'off' else {},
        parameters=dict(cohort_mode=args.cohort_mode,
                        noreturn_boundaries=getattr(args, 'noreturn_boundaries', False)),
        policy=init_policy)
    mark('packet index')
    shipped_products = shipped_product_paths(getattr(args, 'shipped_product_library', []), spec_by_library)
    packets_by_path: dict[Path, tuple[dict[str, Any], ...]] = {}
    packets = timed_call(setup_timings,'packet_index_seconds',packet_index,
                         [item[1] for item in specs], by_path=packets_by_path)
    stack_plan = timed_call(setup_timings,'stack_plan_seconds',plan_function_stack,tuple(packets.values()))
    from armport.sr_function_fault_contract import STORE_ABORT_MEMORY_POLICY, store_abort_source_isas
    check_observation_masks = getattr(args, "check_observation_masks", False)
    input_contract = {
        "schema_version": 1,
        **({"observation_canary": "source-entry-bit-flips-v1"} if check_observation_masks else {}),
        "vector_generator_version": SR_FUNCTION_VECTOR_GENERATOR_VERSION,
        "heap_stack_profile": "seeded",
        "callee_results": "scalar-edges-and-random-v2",
        "call_return_policy": "decoded-link-branches-v2",
        "stack_fixture": stack_plan,
        "seed_policy": "b300000000000000-plus-frozen-ordinal",
        "max_events_per_vector": args.max_events_per_vector,
        "coverage_budget_seconds": args.coverage_budget_seconds,
        "coverage_max_batches": args.coverage_max_batches,
        "coverage_evidence": "mapped-block-pcs-v1",
        "coverage_comparison_batch_floor": min(COVERAGE_COMPARISON_BATCH_FLOOR, args.coverage_max_batches),
        "coverage_scheduler": {"policy": "canonical-waves-v1", "window": args.preparation_workers},
        "coverage_input_admission": "original-arm-resource-scalar-edge-guide-budgets-v9",
        "coverage_source_confirmation": "fresh-exact-input-missing-job-retry-3-v1",
        "coverage_cpu_budget_us": COVERAGE_CPU_BUDGET_US,
        "coverage_cpu_timeout_policy": "fail-gate-v1",
        "coverage_block_visits_per_batch": SR_COVERAGE_BLOCK_BUDGET,
        "coverage_stack_reserve_bytes": 4096,
        "coverage_max_rejected_batches": COVERAGE_MAX_REJECTED_BATCHES,
        "coverage_rejected_batch_budget": "per-mutation-axis-v1",
        "coverage_max_post_selection_rejected_batches":
            COVERAGE_MAX_POST_SELECTION_REJECTED_BATCHES,
        "source_memory_image": "arm32-intercept-traps-v1",
        "abort_memory_contract": STORE_ABORT_MEMORY_POLICY,
        "writable_data_variants":
            "one-nearest-writable-nonexec-page-preserve-loader-slots-v3",
        # Functions whose every admitted input is cut off at the event limit
        # on both sides are compared up to the shorter recorded event prefix;
        # they promote no PCs.
        "event_limit_comparison": "cutoff-min-prefix-v1",
        # Functions whose every input loops without events are searched again
        # with the seeded fixture, then compared up to their last event before
        # the loop. Both previously stopped the campaign, so no stored PASS
        # depends on it.
        "endless_input_policy": ENDLESS_INPUT_POLICY,
        # SVC returns are bound from each image's own instruction map. Coverage
        # previously trapped every SVC owner, so no stored PASS depends on it.
        "coverage_svc_return_binding": "image-instruction-map-v1",
    }
    input_profile = getattr(args, "input_profile", "seeded")
    function_input_profiles = {function: function_input_policy(input_profile, packet)
                               for function, packet in packets.items()}
    # Bounded fixtures cannot size an entry-r0 stack allocation; those
    # functions enter through the A32 r0 <- r1 adapter on both sides.
    # Contracts without such a function keep their exact shape.
    entry_argument_adapters = frozenset(
        function for function, packet in packets.items()
        if function_input_profiles[function] != 'seeded'
        and has_dynamic_stack_adjustment(packet) and entry_r0_sized_stack(packet))
    if entry_argument_adapters:
        input_contract['entry_argument_adapter'] = 'a32-r0-from-r1-for-entry-r0-sized-stack-v1'
    coverage_stop_policy = getattr(args, 'coverage_stop_policy', 'wall-time-v1')
    if coverage_stop_policy != 'wall-time-v1':
        # Bind changed input selection at the existing contract/cache boundary.
        # Legacy contracts and their stored identities keep their exact shape.
        input_contract['coverage_stop_policy'] = coverage_stop_policy
    if getattr(args,'max_output_bytes',SR_FUNCTION_HTTP_OUTPUT_BYTES) != SR_FUNCTION_HTTP_OUTPUT_BYTES:
        input_contract['max_output_bytes'] = args.max_output_bytes
    if input_profile != "seeded":
        input_contract.update(input_profile=input_profile, heap_stack_profile="zero-heap-seeded-stack-v1")
    if input_profile == 'bounded-arguments-v1':
        input_contract['stack_argument_policy'] = 'aapcs-entry-sp-64-byte-scalar-edges-v1'
    if input_profile == 'mixed-arguments-v1':
        input_contract.update(heap_stack_profile='seed-high-bit-bounded-arguments-else-seeded-v1',
            stack_argument_policy='bounded-fixture-aapcs-entry-sp-64-byte-scalar-edges-v1')
    if input_profile in OBJECT_MIXED_INPUT_POLICIES:
        input_contract.update(
            heap_stack_profile='decoded-f16-f32-f64-bounded-arguments-else-mixed-v1',
            stack_argument_policy='bounded-fixture-aapcs-entry-sp-64-byte-scalar-edges-v1',
            function_input_selection=OBJECT_INPUT_SELECTION[input_profile])
    if getattr(args, 'noreturn_boundaries', False):
        input_contract['noreturn_boundary_policy'] = (
            'extraction-and-abi-proved-resolved-call-terminal-v2'
        )
    if getattr(args, 'synthetic_call_links', False):
        from armport.sr_b3 import SYNTHETIC_CALL_LINK_POLICY
        input_contract['synthetic_call_link_policy'] = SYNTHETIC_CALL_LINK_POLICY
    if getattr(args, 'math_input_contracts', False):
        from armport.sr_math_input_contracts import MATH_INPUT_POLICY
        input_contract['abstract_math_input_policy'] = MATH_INPUT_POLICY
    mark('prelinked pages')
    pages = timed_call(setup_timings,'prelinked_pages_seconds',load_prelinked_pages,
                      args.prelinked_dir, stack_bytes=stack_plan["stack_bytes"])
    relocation_slices = prelinked_relocation_slices(args.prelinked_dir)
    fixed_loop_event_limits = {}
    snapshot_budget = getattr(args, 'coverage_snapshot_budget_mib', None)
    if snapshot_budget is not None:
        event_limit, writable_bytes = coverage_snapshot_event_limit(pages, args.max_events_per_vector, snapshot_budget)
        fixed_loop_event_limits = {
            function_id: limit for function_id, packet in packets.items()
            if event_limit < (limit := fixed_call_loop_events(packet)) <= args.max_events_per_vector
        }
        input_contract['coverage_snapshot_budget'] = dict(policy='writable-snapshot-bytes-v1',
            budget_mib=snapshot_budget, writable_bytes=writable_bytes, max_events_per_vector=event_limit,
            fixed_loop_policy='literal-callee-saved-counter-v1',
            fixed_loop_owners=len(fixed_loop_event_limits))
    write_json(args.output_dir / 'input-contract.json', input_contract)
    page_contents = {
        page.guest_address: page.contents
        for page in pages if page.contents is not None
    }
    page_addresses = frozenset(
        address
        for page in pages
        for address in range(
            page.guest_address, page.guest_address + page.byte_count, 4096,
        )
    )
    mark('device capabilities')
    client = create_function_client(args, token)
    if check_observation_masks and client.capabilities.get("function_entry_perturbation_version") != 1:
        raise InputError("SR_FUNCTION_PILOT: observation canary requires an updated worker")
    guard_version = client.capabilities.get('function_memory_guards', {}).get('kernel_range_version')
    if type(guard_version) is not int or guard_version != 1:
        raise InputError('SR_FUNCTION_PILOT: update ARM32 worker for verified kernel-range guards')
    from armport.sr_verify_fn import SR_FUNCTION_KERNEL_GUARD_POLICY
    input_contract['source_guard_policy'] = SR_FUNCTION_KERNEL_GUARD_POLICY
    mark('native runner')
    runner = NativeFunctionTargetRunner(
        args.target_runner or specs[0][3] / "function-target-runner.so"
    )
    if runner.source_image_version != 1:
        raise InputError('SR_FUNCTION_PILOT: rebuild target runner for ARM32 intercept memory image')
    if runner.coverage_block_budget_version != 1:
        raise InputError('SR_FUNCTION_PILOT: rebuild target runner for deterministic coverage budget')
    if runner.coverage_stack_budget_version != 2:
        raise InputError('SR_FUNCTION_PILOT: rebuild target runner for coverage stack budget')
    if entry_argument_adapters and runner.entry_adapter_version != 1:
        raise InputError('SR_FUNCTION_PILOT: rebuild target runner for the entry argument adapter')
    if runner._set_native_entries is not None:
        input_contract['self_entry_policy'] = SELF_ENTRY_POLICY
    output_budget = getattr(args,'max_output_bytes',SR_FUNCTION_HTTP_OUTPUT_BYTES)
    if output_budget > client.capabilities['limits']['max_output_bytes']:
        raise InputError('SR_FUNCTION_PILOT: output budget exceeds worker capability')
    if (output_budget > SR_FUNCTION_HTTP_OUTPUT_BYTES and
        client.capabilities.get('function_transport',{}).get('binary_result_version') != 1):
        raise InputError('SR_FUNCTION_PILOT: large output budget requires binary-result worker update')
    if input_profile != "seeded" and (
        client.capabilities.get("function_input_profiles", {}).get("bounded_object_version") != 1
        or runner.input_profile_version != 1
    ):
        raise InputError("SR_FUNCTION_PILOT: bounded-object fixture requires updated source and target runners")
    if input_profile in ('bounded-arguments-v1', 'mixed-arguments-v1', *OBJECT_MIXED_INPUT_POLICIES) and (
        client.capabilities.get('function_input_profiles',{}).get('bounded_stack_arguments_version') != 1
        or runner.stack_argument_profile_version != 1
    ):
        raise InputError('SR_FUNCTION_PILOT: bounded stack arguments require updated source and target runners')
    if getattr(args, 'noreturn_boundaries', False) and (
        client.capabilities.get('function_boundary_profiles', {}).get('noreturn_version') != 1
        or runner.noreturn_boundary_version != 1
    ):
        raise InputError('SR_FUNCTION_PILOT: noreturn boundaries require updated source and target runners')

    candidates: dict[tuple[str, str], SrFunctionCandidate] = {}
    product_images: dict[str, SrProductFunctionImage] = {}
    coverage_images: dict[str, SrProductFunctionImage] = {}
    coverage_blocks: dict[tuple[str, str], tuple[SrCoverageBlock, ...]] = {}
    target_boundaries: dict[str, tuple[SrTargetBoundary, ...]] = {}
    target_maps: dict[str, SrTargetMapIndex] = {}
    emit_dirs: list[Path] = []
    observation_contracts = {}
    for name, packet_path, emit, target_link, coverage in specs:
        mark('library ' + name)
        emit_dirs.append(emit)
        # T2/T3 contracts: unobservable FP status and dead NZCV, from the emission.
        observation_contracts[name] = load_observation_contracts(emit)
        label = observation_contract_label(emit)
        if label:
            input_contract.setdefault('observation_contract', {})[name] = label
            write_json(args.output_dir / 'input-contract.json', input_contract)
        target_maps[name] = timed_call(setup_timings, 'target_map_index_seconds', init_cache.get,
            name+'/target map', lambda: load_target_map_index(emit), encode=map_record, decode=restore_map)
        preparation_cache_hits += int(init_cache.records[-1]['hit'])
        def library_candidates():
            return tuple(load_function_candidates(
            library=name,
            packets=packet_path,
            emit_library_dir=emit,
            packet_records=packets_by_path[packet_path],
            mapped_pc_values=target_maps[name].mapped_pc_values,
            ))
        for candidate in timed_call(setup_timings,'candidate_validation_seconds',init_cache.get,
                name+'/candidates', library_candidates, encode=candidates_record,
                decode=lambda rows: restore_candidates(rows, name, emit, target_maps[name].mapped_pc_values)):
            candidates[(name, candidate.function_id)] = candidate
        shipped_options = {}
        if name in shipped_products:
            shipped_options['shipped_intercepts'] = tuple(sorted({
                line.removeprefix('.global ').strip()
                for line in (target_link/'intercepts.S').read_text().splitlines()
                if line.startswith('.global sr_')}))
        product_images[name] = timed_call(setup_timings,'product_image_load_seconds',SrProductFunctionImage,
            shipped_products.get(name, target_link / "product-intercept.so"),
            emit / "entries.jsonl", runner, **shipped_options,
        )
        coverage_images[name] = timed_call(setup_timings,'coverage_image_load_seconds',SrProductFunctionImage,
            coverage / "coverage-intercept.so", emit / "entries.jsonl", runner,
            instrumented=True,
        )
        for image in (product_images[name], coverage_images[name]):
            image.prepare_interceptions()
        target_boundaries[name] = timed_call(setup_timings,'target_boundaries_seconds',load_target_boundaries,
                                            args.prelinked_dir,target_link)
        for function_id, blocks in timed_call(setup_timings,'coverage_map_load_seconds',init_cache.get,
                name+'/coverage blocks', lambda: load_blocks(coverage/'coverage-map.jsonl.gz'),
                encode=blocks_record, decode=restore_blocks).items():
            coverage_blocks[(name, function_id)] = blocks
    mark('source intercepts')
    client.fault_source_isas = store_abort_source_isas(
        (candidate.entry, packets[owner]) for (_,owner),candidate in candidates.items())
    noreturn_functions, noreturn_imports = frozenset(), frozenset()
    if getattr(args, 'noreturn_boundaries', False):
        from armport.sr_b3 import source_noreturn_contract
        noreturn_functions, noreturn_imports = source_noreturn_contract(packets.values())
    declared_functions, source_function_inputs = [], {}
    if getattr(args, 'native_helper_plan', None) is not None:
        from armport.sr_source_function_boundaries import (
            SOURCE_FUNCTION_BOUNDARY_POLICY, load_declared_function_boundaries)
        declared_counts = {}
        manifests = read_json(args.prelinked_dir/'sr-c2-summary.json')['images']
        for name, packet_path, *_ in specs:
            inventory_path = packet_path.parent/'module_inventory.json'
            modules = {packet['module_id'] for packet in packets_by_path[packet_path]}
            if len(modules) != 1:
                raise InputError('SR_SOURCE_FUNCTIONS: one source module per library required')
            image_entries = product_images[name].entries
            entry_low = min(entry.guest_address & ~1 for entry in image_entries)
            entry_high = max(entry.guest_address & ~1 for entry in image_entries)
            matches = [item for item in manifests
                if item['guest_base'] + item['rva_low'] <= entry_low
                and entry_high < item['guest_base'] + item['rva_high']]
            if len(matches) != 1:
                raise InputError('SR_SOURCE_FUNCTIONS: source image range is ambiguous')
            manifest = matches[0]
            items, original = load_declared_function_boundaries(inventory_path,
                module_id=next(iter(modules)), guest_base=manifest['guest_base'],
                known_entries=frozenset((entry.guest_address & ~1, entry.isa)
                    for entry in product_images[name].entries),
                mapped_pc_values=target_maps[name].mapped_pc_values,
                noreturn_symbols=noreturn_imports)
            declared_functions.extend(items)
            declared_counts[name] = len(items)
            source_function_inputs[name+'/source-function-inventory'] = inventory_path
            source_function_inputs[name+'/original-source'] = original
        input_contract['source_declared_function_boundaries'] = dict(
            policy=SOURCE_FUNCTION_BOUNDARY_POLICY, opaque_untranslated=declared_counts)
        write_json(args.output_dir/'input-contract.json', input_contract)
        print('sr-source-functions opaque_untranslated=%d' % len(declared_functions), flush=True)
    source_index = timed_call(setup_timings,'source_intercept_index_seconds',build_source_intercept_index,
        emit_dirs, args.prelinked_dir,
        boundary_emit_dirs=(args.support_emit,),
        noreturn_functions=noreturn_functions, noreturn_imports=noreturn_imports,
        declared_functions=declared_functions,
    )

    prepared_index, preparation_fallback = timed_call(setup_timings, 'native_preparer_build_seconds',
        optional_function_preparer, args.output_dir/'host-preparation.so', source_index.intercepts)
    source_index = replace(source_index, prepared_index=prepared_index)
    client.artifact_preparer = (NativeArtifactPreparer(prepared_index)
                               if prepared_index is not None else None)
    preparation_backend = dict(name='cpp' if prepared_index is not None else 'python',
                               fallback_reason=preparation_fallback)
    print(f"sr-function-preparation backend={preparation_backend['name']} "
          f"reason={preparation_fallback or 'available'}", flush=True)

    mark('plan validation')
    pilot_records = list(read_jsonl(args.pilot / "pilot-functions.jsonl"))
    plan_summary = json.loads((args.pilot / "pilot-summary.json").read_text())
    if (args.cohort_mode == 'affected') != (plan_summary.get('scope') == 'affected_functions'):
        raise InputError('SR_FUNCTION_PLAN: affected scope requires explicit affected execution mode')
    selected = init_cache.get('plan validation', lambda: validate_static_plan(pilot_records, plan_summary, candidates,
                           scope="frozen_pilot" if args.cohort_mode == "pilot" else plan_summary.get('scope', 'all_s_tier'),
                           packet_records={name: packets_by_path[path] for name, path, *_ in specs}),
                           encode=selected_record, decode=lambda rows: restore_selected(rows, candidates))
    mark('helpers and veneers')
    native_helpers = None
    helper_plan = getattr(args, 'native_helper_plan', None)
    if helper_plan is not None:
        from armport.sr_native_helpers import (NativeHelperIndex, NATIVE_HELPER_POLICY,
                                             MAX_NATIVE_OWNERS, helper_eligibility)
        if runner._set_native_entries is None:
            raise InputError('SR_NATIVE_HELPERS: target runner requires native entry support')
        helper_records = list(read_jsonl(helper_plan / 'pilot-functions.jsonl'))
        helper_summary = json.loads((helper_plan / 'pilot-summary.json').read_text())
        helper_scope = helper_summary.get('scope')
        if helper_scope not in {'all_s_tier', 'all_non_curl', 'affected_functions'}:
            raise InputError('SR_NATIVE_HELPERS: complete statically qualified plan required')
        helper_selected = init_cache.get('helper plan validation', lambda: validate_static_plan(
            helper_records, helper_summary, candidates, scope=helper_scope,
            packet_records={name: packets_by_path[path] for name, path, *_ in specs}),
            encode=selected_record, decode=lambda rows: restore_selected(rows, candidates))
        eligible = helper_eligibility(
            ((r['library'], r['function_id']) for r in helper_records), candidates, target_maps,
            include_unchanged=helper_scope == 'affected_functions')
        native_helpers = init_cache.get('helper dependencies', lambda: NativeHelperIndex(
            eligible, packets,
            candidates=candidates, contents=page_contents,
            boundary_keys=source_index.keys,
            executable_pages=frozenset(address
                for page in pages if page.permissions & 4
                for address in range(page.guest_address,
                                     page.guest_address + page.byte_count, 4096))),
            encode=helpers_record, decode=lambda record: restore_helpers(record, eligible, packets))
        print('sr-native-helpers eligible=%d opaque_unadmitted=%d' % (
            len(eligible), len(native_helpers.unadmitted_helpers)), flush=True)
        # Freeze every closure before any execution, including bound failures.
        for record in pilot_records:
            native_helpers.owners(record['library'], record['function_id'])
        input_contract['native_helper_composition'] = dict(policy=NATIVE_HELPER_POLICY,
            max_owners=MAX_NATIVE_OWNERS, plan=helper_summary['artifact_identity'])
        input_contract['native_helper_observation'] = 'predeclared-owner-proofs-union-v1'
        write_json(args.output_dir / 'input-contract.json', input_contract)
    import_veneers = None
    active = {(record['library'],owner) for record in pilot_records
              for owner in (native_helpers.owners(record['library'],record['function_id'])
                            if native_helpers else (record['function_id'],))}
    # An overlapping opaque entry needs the instrumented instruction map.
    # Its lazy construction in a child otherwise duplicates a complete library
    # index in every worker. Predeclare that need and validate once before fork.
    map_libraries = set()
    for library, owner in sorted(active):
        if library in map_libraries:
            continue
        candidate, packet = candidates[(library, owner)], packets[owner]
        isa = 2 if packet['source_isa'] == 'thumb' else 1
        if any(0 < item['offset'] < candidate.code_size
               and (candidate.entry + item['offset'], isa) in source_index.keys
               for item in packet.get('instructions', ())):
            map_libraries.add(library)
    for library in sorted(map_libraries):
        for image in (product_images[library], coverage_images[library]):
            if image is product_images[library]:
                image.instruction_ranges(spec_by_library[library][2], target_maps[library])
            else:
                image._instruction_ranges = timed_call(setup_timings, 'shared_instruction_map_seconds',
                    init_cache.get, library+'/coverage instruction ranges',
                    lambda: image.instruction_ranges(spec_by_library[library][2], target_maps[library]),
                    encode=ranges_record, decode=restore_ranges)
    if getattr(args,'import_veneers',False):
        from armport.sr_import_veneers import ImportVeneerIndex, IMPORT_VENEER_POLICY
        if runner.import_veneer_version != 1:
            raise InputError('SR_IMPORT_VENEER: updated target runner required')
        import_veneers = ImportVeneerIndex(page_contents,target_boundaries)
        for library,owner in sorted(active):
            import_veneers.for_owner(library,candidates[(library,owner)],packets[owner])
        input_contract['import_veneer_policy'] = IMPORT_VENEER_POLICY
        write_json(args.output_dir / 'input-contract.json',input_contract)
    # One streamed immutable environment boundary per run, not per nested record.
    mark('environment binding')
    paths = {f"prelinked/{p.name}": p for p in args.prelinked_dir.iterdir() if p.is_file()}
    paths.update(source_function_inputs)
    paths['runner'] = args.target_runner or specs[0][3]/'function-target-runner.so'
    paths['support-entries'] = args.support_emit/'entries.jsonl'
    root = Path(__file__).resolve().parents[1]
    driver = Path(__file__).resolve()
    implementation, _ = implementation_inputs(driver, root/'src/armport')
    implementation.setdefault('driver', driver)
    paths.update(implementation)
    if prepared_index is not None:
        paths['implementation/sr-function-prepare-native'] = root/'native/sr_prepare/intercepts.cpp'
        paths['implementation/sr-function-prepare-library'] = prepared_index.library_path
    if args.stage_checkpoint_cache is not None and not args.execution_pass:
        raise InputError('SR_STAGE_CHECKPOINT: execution pass is required')
    for name, packet_path, emit, target_link, coverage in specs:
        for label,path in (('packets',packet_path),('entries',emit/'entries.jsonl'),
                           ('map',emit/'sr-map.jsonl.gz'),('product',shipped_products.get(name,target_link/'product-intercept.so')),
                           ('intercepts',target_link/'intercepts.S'),
                           ('coverage',coverage/'coverage-intercept.so'),
                           ('coverage-map',coverage/'coverage-map.jsonl.gz')):
            paths[f'{name}/{label}'] = path
    math_constraints = {}
    math_generator = None
    if getattr(args, 'math_input_contracts', False):
        from armport.sr_math_input_contracts import build_constraint_index, MATH_INPUT_POLICY
        from armport.sr_vectors import NativeVectorGenerator
        from collections import Counter
        math_constraints = build_constraint_index(candidates, packets, source_index, target_boundaries,
            native_helpers=native_helpers,
            roots=((r['library'], r['function_id']) for r in pilot_records))
        math_generator = NativeVectorGenerator(paths['runner'])
        write_json(args.output_dir/'math-input-contracts.json', dict(policy=MATH_INPUT_POLICY,
            owners=sum(bool(value) for value in math_constraints.values()),
            constraints=sum(map(len, math_constraints.values())),
            symbols=dict(Counter(item.symbol for value in math_constraints.values() for item in value))))
    init_cache.require_unchanged()
    work_environment = timed_call(setup_timings,'work_environment_binding_seconds',work_environment_identity,paths)
    ledger_libraries = None
    ledger_build_binding = None
    if getattr(args, "ledger_build_config", None) is not None:
        ledger_libraries = read_ledger_libraries(args.ledger_build_config)
        if ({item.library.name for item in ledger_libraries} != set(spec_by_library)
                or any(item.library.packets.resolve() != spec_by_library[item.library.name][1].resolve()
                       or item.emitted.resolve() != spec_by_library[item.library.name][2].resolve()
                       for item in ledger_libraries)):
            raise InputError("SR_LEDGER_D_BUILD: configured libraries differ from the actual B3 inputs")
        ledger_build_binding = capture_function_build_binding(ledger_libraries, work_environment)
    return {
        "specs": specs,
        "spec_by_library": spec_by_library,
        "packets": packets,
        "stack_plan": stack_plan,
        "input_contract": input_contract,
        "input_profile": input_profile,
        "function_input_profiles": function_input_profiles,
        "entry_argument_adapters": entry_argument_adapters,
        "relocation_slices": relocation_slices,
        "fixed_loop_event_limits": fixed_loop_event_limits,
        "pages": pages,
        "page_contents": page_contents,
        "page_addresses": page_addresses,
        "client": client,
        "runner": runner,
        "candidates": candidates,
        "product_images": product_images,
        "coverage_images": coverage_images,
        "coverage_blocks": coverage_blocks,
        "target_boundaries": target_boundaries,
        "target_maps": target_maps,
        "observation_contracts": observation_contracts,
        "source_index": source_index,
        "preparation_backend": preparation_backend,
        "math_constraints": math_constraints,
        "math_generator": math_generator,
        "native_helpers": native_helpers,
        "import_veneers": import_veneers,
        "pilot_records": pilot_records,
        "plan_summary": plan_summary,
        "work_cache": client.cache_store,
        "work_environment": work_environment,
        "ledger_libraries": ledger_libraries,
        "ledger_build_binding": ledger_build_binding,
        "ledger_environment_paths": paths if ledger_libraries is not None else None,
        "capability_identity": client.capabilities['capability_identity'],
        "setup_timings": (mark(None), dict(setup_timings))[1],
        "preparation_cache_hits": preparation_cache_hits,
        "initialization_cache": init_cache.snapshot(),
    }


def run_pilot(args: argparse.Namespace, state: dict[str, Any]) -> int:
    for name, default in (('cache_read_policy','reuse'),('cache_max_mib',None),('cache_reserve_mib',1024),('control_timeout_seconds',3.0),('max_output_bytes',SR_FUNCTION_HTTP_OUTPUT_BYTES)):
        if not hasattr(args,name):
            setattr(args,name,default)
    token = os.environ.get(args.auth_token_env)
    if not token and getattr(args, 'remote_devices', None) is None:
        raise SystemExit(f"missing {args.auth_token_env}")
    if args.output_dir.exists() and any(args.output_dir.iterdir()):
        raise SystemExit(f"output namespace is not empty: {args.output_dir}")
    state["owns_output"] = True
    if args.coverage_budget_seconds <= 0 or args.coverage_max_batches <= 0:
        raise SystemExit("coverage budget and batch limit must be positive")
    if type(args.max_output_bytes) is not int or not 96 <= args.max_output_bytes <= SR_FUNCTION_MAX_OUTPUT_BYTES:
        raise SystemExit('output budget must be 96..67108864 bytes')
    if args.workers is not None and args.workers <= 0:
        raise SystemExit("workers must be positive")
    if (args.cache_max_mib is not None and args.cache_max_mib < 0) or args.cache_reserve_mib < 0:
        raise SystemExit("cache budget and headroom must be nonnegative")
    if not 1 <= args.preparation_workers <= 64:
        raise SystemExit("preparation workers must be 1..64")
    if not 1 <= args.function_workers <= 64:
        raise SystemExit("function workers must be 1..64")
    if not 0 < args.coverage_call_timeout_seconds <= 300:
        raise SystemExit('coverage call deadline must be >0 and <=300 seconds')
    if args.function_workers > 1 and args.preparation_workers != 1:
        raise SystemExit("function pipelining requires one preparation stream per isolated function")
    if not 1 <= args.max_events_per_vector <= SR_FUNCTION_MAX_EVENTS_PER_VECTOR:
        raise SystemExit(
            f"max events per vector must be between 1 and {SR_FUNCTION_MAX_EVENTS_PER_VECTOR}"
        )
    if not (args.support_emit / "entries.jsonl").is_file():
        raise SystemExit("SR_FUNCTION_PILOT: support emit entries are missing")
    if args.start < 0 or args.limit is not None and args.limit <= 0:
        raise SystemExit("start must be nonnegative and limit must be positive")

    reporter = None if args.no_remote_progress else ProgressReporter(
        script_name="sr-function-pilot", server=args.progress_server,
    )
    run_started = time.monotonic()
    worker_capacity = 1
    # Setup is part of this task: it owns the share of expected wall time it
    # takes before function execution, so the bar never idles at 0%.
    # Isolated shards inherit an already indexed plan and publish no progress.
    # Counting that whole file for every function makes scheduling quadratic.
    weights = setup_weights(args) if reporter is not None else []
    setup_seconds = sum(value for _, value in weights)
    planned = 0
    if reporter is not None:
        try:
            with (args.pilot / "pilot-functions.jsonl").open('rb') as handle:
                planned = sum(1 for _ in handle)
        except OSError:
            planned = 300
    if args.limit is not None:
        planned = min(planned, args.limit)
    setup_share = setup_seconds / (setup_seconds + FUNCTION_SECONDS_ESTIMATE * max(1, planned))

    def report(
        phase: str,
        completed: int,
        total: int,
        *,
        active_workers: int = 0,
        reported_capacity: int | None = None,
        overall_completed: int = 0,
        overall_total: int = 300,
        setup_fraction: float | None = None,
    ) -> None:
        previous_phase = state.get('phase')
        state["phase"] = phase
        title = phase.split(';', 1)[0]
        if phase == "setup" and completed >= total:
            state["pilot_setup_complete"] = True
        if reporter is None:
            return
        if previous_phase is None or previous_phase.split(';', 1)[0] != title:
            print('sr-b3-phase phase=%s completed=%d/%d' % (title, completed, total), flush=True)
        now = time.monotonic()
        elapsed = max(0.0, now - run_started)
        overall = 100.0 * overall_completed / max(1, overall_total)
        if setup_fraction is not None:
            task_progress = 100.0 * setup_share * setup_fraction
        else:
            task_progress = 100.0 * setup_share + (1.0 - setup_share) * overall
        phase_progress = (100.0 * setup_fraction if setup_fraction is not None
                          else 100.0 * completed / max(1, total))
        reporter.report({
            # Some tracker clients display only the stage field. Keep the
            # execution pass and phase visible there as well as in `phase`.
            "stage": ('sr-b3-pilot' if args.cohort_mode == 'pilot' else 'sr-b3-functions')
                     + ' · ' + (getattr(args, 'execution_pass', None) or args.cohort_mode)
                     + ' · ' + title,
            "stage_current": state.get("function_ordinal", 0),
            "stage_total": state.get("cohort_size", 300 if args.cohort_mode == "pilot" else 0),
            "phase": phase,
            "progress": phase_progress,
            "task_progress": task_progress,
            "total_progress_all_tasks": task_progress,
            "items_completed": completed,
            "items_total": total,
            "uptime": elapsed,
            "eta": function_execution_eta(now, state, overall_completed, overall_total),
            "cpus_active": active_workers,
            "cpus_total": (reported_capacity if reported_capacity is not None else
                           args.preparation_workers if phase == "coverage" else worker_capacity),
        })

    order = [name for name, _ in weights]
    seconds = dict(weights)

    def setup_progress(name):
        if reporter is None:
            return
        done = sum(seconds[item] for item in order[:order.index(name)]) if name in order else 0.0
        report("setup · " + name, order.index(name) if name in order else 0, len(order),
               setup_fraction=done / setup_seconds)

    context = load_pilot_context(args, token, progress=setup_progress)
    if reporter is not None:
        cache = context.get('initialization_cache', {})
        print('sr-init-cache hits=%d misses=%d binding_seconds=%.3f' % (
            cache.get('hits', 0), cache.get('misses', 0), cache.get('binding_seconds', 0)), flush=True)
    input_profile = getattr(args, 'input_profile', 'seeded')
    specs = context["specs"]
    spec_by_library = context["spec_by_library"]
    packets = context["packets"]
    stack_plan = context["stack_plan"]
    input_contract = context["input_contract"]
    coverage_event_limit = input_contract.get('coverage_snapshot_budget', {}).get(
        'max_events_per_vector', args.max_events_per_vector)
    relocation_slices = context.get('relocation_slices', {})
    fixed_loop_event_limits = context.get('fixed_loop_event_limits', {})
    pages = context["pages"]
    page_contents = context["page_contents"]
    page_addresses = context["page_addresses"]
    client = context["client"]
    runner = context["runner"]
    candidates = context["candidates"]
    product_images = context["product_images"]
    coverage_images = context["coverage_images"]
    coverage_blocks = context["coverage_blocks"]
    target_boundaries = context["target_boundaries"]
    target_maps = context["target_maps"]
    observation_contracts = context["observation_contracts"]
    source_index = context["source_index"]
    pilot_records = context["pilot_records"]
    plan_summary = context["plan_summary"]
    state["input_contract"] = input_contract
    args.output_dir.mkdir(parents=True, exist_ok=True)
    write_json(args.output_dir / "input-contract.json", input_contract)
    remote_workers = client.max_concurrency if args.workers is None else args.workers
    if remote_workers > client.max_concurrency:
        raise SystemExit("workers must not exceed the remote function max_concurrency")
    worker_capacity = remote_workers
    state["remote_workers"] = remote_workers
    cohort_size = len(pilot_records)
    if args.limit is None:
        args.limit = cohort_size - args.start
    if args.start >= cohort_size or args.start + args.limit > cohort_size:
        raise SystemExit("diagnostic slice is outside the frozen cohort")
    selected_records = tuple(enumerate(
        pilot_records[args.start:args.start + args.limit], start=args.start))
    state["functions_planned"] = len(selected_records)
    state["cohort_size"] = cohort_size
    report("setup", 1, 1, overall_total=len(selected_records))
    state["setup_seconds"] = round(time.monotonic() - run_started, 3)
    state['execution_started_at'] = time.monotonic()
    if args.function_workers > 1:
        from armport.sr_b3_pipeline import run_function_pipeline
        return run_function_pipeline(args, state, context, selected_records, remote_workers,
                                     run_pilot=run_pilot, report=report)
    preparation_pool = None
    if args.preparation_workers > 1:
        preparation_pool = ProcessPoolExecutor(
            max_workers=args.preparation_workers, mp_context=multiprocessing.get_context("fork"),
            initializer=initialize_coverage_worker,
            initargs=({"candidates": candidates, "packets": packets, "source_index": source_index,
                       "images": coverage_images, "target_boundaries": target_boundaries,
                       "target_maps": target_maps, "prelinked_dir": args.prelinked_dir,
                       "native_helpers": context.get('native_helpers'),
                       "import_veneers": context.get('import_veneers'),
                       "specs": spec_by_library, "pages": pages, "blocks": coverage_blocks,
                       "runner": runner, "max_events": coverage_event_limit,
                       "relocation_slices": relocation_slices,
                       "fixed_loop_event_limits": fixed_loop_event_limits,
                       "max_output_bytes": args.max_output_bytes,
                       "stack_bytes": stack_plan["stack_bytes"],
                       "input_contract": input_contract,
                       "function_input_profiles": context['function_input_profiles'],
                       "entry_argument_adapters": context['entry_argument_adapters']},),
        )
    state["preparation_pool"] = preparation_pool
    state["preparation_workers"] = args.preparation_workers
    evidence: list[dict[str, Any]] = state["evidence"]
    start = time.monotonic()
    stop_reason = "completed"
    stopped_at: str | None = None
    failure_details: dict[str, Any] | None = None
    cache_hits = 0
    work_hits = 0
    source_hits = 0
    phase_timings = defaultdict(float)
    work_cache = context['work_cache']
    executor = ThreadPoolExecutor(
        max_workers=remote_workers, thread_name_prefix="sr-b3-remote",
    )
    state["remote_executor"] = executor
    for ordinal, record in selected_records:
        from armport.sr_math_input_contracts import math_return_cache_info
        math_cache_before = math_return_cache_info()
        state["function_ordinal"] = ordinal + 1
        library = str(record.get("library", ""))
        function_id = str(record.get("function_id", ""))
        state["function_id"] = function_id
        state["phase"] = "construction"
        candidate = candidates.get((library, function_id))
        if candidate is None:
            stop_reason = "pilot_function_not_found"
            stopped_at = function_id
            break
        packet = packets[function_id]
        input_profile = context['function_input_profiles'][function_id]
        blocks = coverage_blocks.get((library, function_id), ())
        if not blocks:
            stop_reason = "coverage_blocks_missing"
            stopped_at = function_id
            break

        primary_symbol = product_images[library].primary_by_function[function_id].symbol
        references = load_target_references(spec_by_library[library][2], primary_symbol)
        work_binding = dict(environment=context['work_environment'],
            capability=context['capability_identity'], plan=plan_summary['artifact_identity'],
            input_contract=input_contract,ordinal=ordinal,library=library,function_id=function_id,
            references=sorted(references))
        cached = work_cache.load(work_binding) if args.cache_read_policy == 'reuse' else None
        if cached is not None:
            if (cached.get('function_id') != function_id or cached.get('library') != library
                or cached.get('entry') != candidate.entry or cached.get('exact_pcs') != candidate.exact_pcs
                or cached.get('input_contract') != input_contract
                or cached.get('coverage',{}).get('total_blocks') != len(blocks)
                or cached.get('event_differences') != 0 or cached.get('vectors',0) <= 0
                or cached.get('compared_vectors') != cached.get('vectors')):
                raise InputError('SR_WORK_CACHE: complete function binding differs; bytes preserved')
            evidence.append(cached)
            cache_hits += 1
            work_hits += 1
            report('validated-work-reuse',len(evidence),len(selected_records),
                   overall_completed=len(evidence),overall_total=len(selected_records))
            print(f'sr-b3-pilot function={ordinal+1}/{cohort_size} cache=validated-work decision=PASS',flush=True)
            continue
        hits_before = cache_hits
        function_started = time.monotonic()
        function_cpu = time.process_time()

        owners = active_native_owners(context, library, function_id)
        contract_for_owner = observation_contracts[library]
        observation = compose_observation_contracts(contract_for_owner(function_id),
            (contract_for_owner(owner) for owner in owners if owner != function_id))
        intercepts = composed_source_intercepts(context, library, owners)
        coverage_image = coverage_images[library]
        coverage_entry, coverage_intercepts, coverage_native_entries = composed_target_bindings(
            context, coverage_image, library, function_id, owners, intercepts,
            args.prelinked_dir, spec_by_library[library][2])
        counters = SrCoverageCounters(coverage_image.native_library, blocks)
        initial = SrCoverageInputBatch(
            0xB3_00_0000_0000_0000 + ordinal, 0, 1,
        )
        comparison_batch = build_real_batch(
            candidate, packet, pages=pages, intercepts=intercepts,
            vector_seed=initial.vector_seed,
            first_vector_index=initial.first_vector_index,
            vector_count=initial.vector_count,
            max_events_per_vector=args.max_events_per_vector,
            stack_bytes=stack_plan["stack_bytes"],
            input_profile=batch_input_profile(input_profile, initial.vector_seed),
            entry_argument_adapter=function_id in context['entry_argument_adapters'],
        )
        comparison_batch = replace(comparison_batch, call_returns=composed_call_returns(context, library, owners),
                                 max_output_bytes=args.max_output_bytes)
        owner_event_limit = fixed_loop_event_limits.get(function_id, coverage_event_limit)
        coverage_batch = (comparison_batch if owner_event_limit == comparison_batch.max_events_per_vector
                          else replace(comparison_batch, max_events_per_vector=owner_event_limit))
        coverage_encoded = bytearray(encode_function_batch(coverage_batch))
        phase_timings['construction_seconds'] += time.monotonic()-function_started
        # Inputs both sides cut off at the event limit, in attempt order.
        cutoff_batches: list[SrCoverageInputBatch] = []
        # Inputs that spent the local block budget, with their fixture.
        endless_batches: list[tuple[str, SrCoverageInputBatch]] = []
        endless_limits: dict[SrCoverageInputBatch, int] = {}

        def note_cutoff(batch, unavailable):
            if unavailable is not None and unavailable.status == SR_FUNCTION_COVERAGE_BLOCK_BUDGET:
                endless_batches.append((input_profile, batch))
            if (unavailable is not None and unavailable.reason == 'resource'
                    and unavailable.status == SR_FUNCTION_EVENT_LIMIT):
                cutoff_batches.append(batch)

        def execute_coverage(batch: SrCoverageInputBatch):
            nonlocal coverage_attempts
            state["phase"] = "coverage"
            counters.reset()
            attempt_encoded = coverage_attempt_bytes(
                coverage_batch, coverage_encoded, batch, input_profile, relocation_slices)
            unavailable = screen_math_input(context, (library, function_id), batch,
                attempt_encoded, args.output_dir, state, coverage_attempts)
            if unavailable is not None:
                coverage_attempts += 1
                return unavailable
            checkpoint = context.get('coverage_checkpoint')
            if checkpoint is not None:
                checkpoint(ordinal,attempt_encoded)
            try:
                result = runner.execute(
                    attempt_encoded,
                    function_entry=coverage_entry, intercepts=coverage_intercepts,
                    native_entries=coverage_native_entries,
                    coverage_cpu_budget_us=COVERAGE_CPU_BUDGET_US,
                )
            finally:
                if checkpoint is not None:
                    context['coverage_checkpoint_end']()
            unavailable = screen_coverage_resource_input(result, batch, attempt_encoded,args.output_dir,state,
                client,attempt=coverage_attempts,failure_context=runner.last_failure_context)
            note_cutoff(batch, unavailable)
            coverage_attempts += 1
            if coverage_attempts == 1 or coverage_attempts % 64 == 0:
                report(
                    "coverage", coverage_attempts, args.coverage_max_batches,
                    overall_completed=len(evidence), overall_total=len(selected_records),
                )
            return unavailable if unavailable is not None else counters.covered()

        coverage_attempts = 0
        def execute_coverage_wave(wave: Sequence[SrCoverageInputBatch]):
            nonlocal coverage_attempts
            state["phase"] = "coverage"
            report("coverage", coverage_attempts, args.coverage_max_batches,
                   active_workers=len(wave), overall_completed=len(evidence),
                   overall_total=len(selected_records))
            futures = []
            for position, batch in enumerate(wave):
                attempt_encoded = coverage_attempt_bytes(
                    coverage_batch, coverage_encoded, batch, input_profile, relocation_slices)
                unavailable = screen_math_input(context, (library, function_id), batch,
                    attempt_encoded, args.output_dir, state, coverage_attempts + position)
                futures.append(unavailable if unavailable is not None else
                    preparation_pool.submit(execute_coverage_worker, (library, function_id), batch))
            observations = []
            for batch, future in zip(wave, futures, strict=True):
                if isinstance(future, SrCoverageUnavailable):
                    coverage_attempts += 1
                    observations.append(future)
                    continue
                status, runs, failure_index, observed, failure_context = future.result()
                attempt_encoded = coverage_attempt_bytes(
                    coverage_batch, coverage_encoded, batch, input_profile, relocation_slices)
                unavailable = screen_coverage_resource_input(SimpleNamespace(status=status,vector_runs=runs,
                    failure_vector_index=failure_index),batch,attempt_encoded,args.output_dir,state,client,
                    attempt=coverage_attempts,failure_context=failure_context)
                note_cutoff(batch, unavailable)
                coverage_attempts += 1
                observations.append(unavailable if unavailable is not None else observed)
            return tuple(observations)

        def search_inputs(execute_many):
            return coverage_guided_inputs(
                len(blocks), execute_coverage,
                initial_vector_indices=function_scalar_edge_indices(
                    batch_input_profile(input_profile, initial.vector_seed)),
                vector_seed=initial.vector_seed,
                batch_vectors=1,
                budget_seconds=args.coverage_budget_seconds,
                max_batches=args.coverage_max_batches,
                min_selected_batches=input_contract["coverage_comparison_batch_floor"],
                stop_policy=getattr(args, 'coverage_stop_policy', 'wall-time-v1'),
                execute_many=execute_many,
                execution_window=args.preparation_workers if execute_many is not None else 1,
                max_rejected_batches=COVERAGE_MAX_REJECTED_BATCHES,
                max_post_selection_rejected_batches=
                    COVERAGE_MAX_POST_SELECTION_REJECTED_BATCHES,
            )

        def reaches_event_limit(batch, limit):
            counters.reset()  # Refills the block budget the last run spent.
            encoded = bytearray(encode_function_batch(replace(
                coverage_batch, vector_seed=batch.vector_seed,
                first_vector_index=batch.first_vector_index, vector_count=batch.vector_count,
                input_profile=batch_input_profile(input_profile, batch.vector_seed),
                max_events_per_vector=limit)))
            return runner.execute(encoded, function_entry=coverage_entry,
                intercepts=coverage_intercepts, native_entries=coverage_native_entries,
                coverage_cpu_budget_us=COVERAGE_CPU_BUDGET_US).status == SR_FUNCTION_EVENT_LIMIT

        guidance = search_inputs(execute_coverage_wave if preparation_pool is not None else None)
        attempted_batches, rejected_batches = guidance.attempted_batches, guidance.rejected_batches
        guidance_seconds = guidance.elapsed_seconds
        if not guidance.selected and not cutoff_batches and endless_batches:
            first_profile = input_profile
            retry_profile = endless_retry_profile(
                first_profile, function_id in context['entry_argument_adapters'])
            if retry_profile is not None:
                input_profile = retry_profile
                guidance = search_inputs(None)
                attempted_batches += guidance.attempted_batches
                rejected_batches += guidance.rejected_batches
                guidance_seconds += guidance.elapsed_seconds
            if not guidance.selected and not cutoff_batches:
                for input_profile in dict.fromkeys((first_profile, input_profile)):
                    for batch in (item for profile, item in endless_batches if profile == input_profile):
                        # Page variants change the encoded image, not the loop search.
                        if batch.writable_page_variant or len(cutoff_batches) == ENDLESS_PREFIX_BATCHES:
                            continue
                        limit = endless_event_limit(
                            lambda value: reaches_event_limit(batch, value), owner_event_limit)
                        if limit:
                            cutoff_batches.append(batch)
                            endless_limits[batch] = limit
                    if cutoff_batches:
                        break
        report("coverage", attempted_batches, attempted_batches,
               overall_completed=len(evidence), overall_total=len(selected_records))
        phase_timings['coverage_guidance_seconds'] += guidance_seconds
        phase_timings['coverage_batches'] += attempted_batches
        phase_started = time.monotonic()
        state["phase"] = "target-preparation"
        # Without any completing input, inputs cut off at the event limit on
        # both sides are compared up to the shorter prefix and promote nothing.
        cutoff_mode = not guidance.selected and bool(cutoff_batches)
        if not guidance.selected and rejected_batches and not cutoff_mode:
            raise InputError('coverage input admission exhausted without an executable source input; '
                             f'attempts={attempted_batches} rejected={rejected_batches} '
                             f'elapsed_seconds={guidance_seconds:.3f}')
        selected = guidance.selected or tuple(cutoff_batches) or (initial,)
        cutoff_vectors = cutoff_events = 0
        del coverage_encoded

        product_image = product_images[library]
        product_entry, product_intercepts, product_native_entries = composed_target_bindings(
            context, product_image, library, function_id, owners, intercepts,
            args.prelinked_dir, spec_by_library[library][2])
        product_pc_map = tuple(sorted((item for owner in owners for item in bind_target_pc_map(
            target_maps[library], product_image.primary_by_function[owner].symbol,
            product_image.primary_by_function[owner].host_address,
            source_fault_alignments(packets[owner], candidates[(library, owner)].entry,
                                    page_contents=page_contents))), key=lambda item: item.host_start))
        prepared: list[tuple[SrCoverageInputBatch, Any, Any, tuple[int, ...]]] = []
        forward: list[tuple[Any, Any]] = []
        differences = 0
        contract_usage = {}
        observation_canary_vectors = 0
        vectors = 0
        failure: dict[str, Any] | None = None
        for batch in selected:
            portable = replace(
                comparison_batch,
                vector_seed=batch.vector_seed,
                first_vector_index=batch.first_vector_index,
                vector_count=batch.vector_count,
                input_profile=batch_input_profile(input_profile, batch.vector_seed),
                max_events_per_vector=endless_limits.get(batch, comparison_batch.max_events_per_vector),
                pages=coverage_variant_pages(
                    comparison_batch.pages,
                    comparison_batch.function_entry,
                    batch.writable_page_variant,
                    relocation_slices,
                ),
            )
            discovery_encoded = encode_function_batch(portable)
            discovery = runner.execute(
                discovery_encoded, function_entry=product_entry,
                intercepts=product_intercepts, pc_map=product_pc_map,
                native_entries=product_native_entries,
            )
            completed = discovery.status == 0 and discovery.vector_runs == batch.vector_count
            if not (completed or cutoff_mode and is_cutoff(discovery, batch)):
                failure = {
                    "stage": "target_guard_discovery",
                    "status": discovery.status,
                    "vector_runs": discovery.vector_runs,
                    "expected_vectors": batch.vector_count,
                    "failure_vector_index": discovery.failure_vector_index,
                }
                break
            # A cutoff never faulted, so it discovers no undeclared pages.
            guarded = add_target_fault_guards(
                portable, discovery, page_addresses=page_addresses,
            ) if completed else portable
            guard_pages = tuple(
                page.guest_address for page in guarded.pages if page.guard
            )
            encoded = discovery_encoded if guarded is portable else encode_function_batch(guarded)
            target = discovery if guarded is portable else runner.execute(
                encoded, function_entry=product_entry,
                intercepts=product_intercepts, pc_map=product_pc_map,
                native_entries=product_native_entries,
            )
            if not (target.status == 0 and target.vector_runs == batch.vector_count
                    or cutoff_mode and is_cutoff(target, batch)):
                failure = {
                    "stage": "target_forward",
                    "status": target.status,
                    "vector_runs": target.vector_runs,
                    "expected_vectors": batch.vector_count,
                    "failure_vector_index": target.failure_vector_index,
                }
                break
            # The template shares frozen image pages. Re-encoding it is exact
            # and avoids retaining one whole image per selected coverage input.
            prepared.append((batch, guarded, target, guard_pages))

        if failure is None:
            del discovery_encoded, encoded, discovery, target
            phase_timings['target_preparation_seconds'] += time.monotonic()-phase_started
            phase_started = time.monotonic()
            state["phase"] = "source-forward"
            outcomes = execute_remote_batches(
                executor,
                client,
                tuple(
                    (
                        lambda portable=portable: encode_function_batch(portable),
                        f"sr-b3-pilot-f{ordinal:03d}-v{batch.first_vector_index:08x}",
                    )
                    for batch, portable, _, _ in prepared
                ),
                max_pending=remote_workers,
                progress_callback=lambda done, total: report(
                    "source-forward", done, total,
                    active_workers=min(remote_workers, max(0, total - done)),
                    overall_completed=len(evidence),
                    overall_total=len(selected_records),
                ),
            )
            for index, ((batch, portable, target, guard_pages), (source, hit, _)) in enumerate(zip(
                prepared, outcomes, strict=True,
            )):
                encoded = lambda portable=portable: encode_function_batch(portable)
                cache_hits += int(hit)
                source_hits += int(hit)
                if not (source.status == 0 and source.vector_runs == batch.vector_count
                        or cutoff_mode and is_cutoff(source, batch)):
                    failure = {
                        "stage": "source_forward",
                        "status": source.status,
                        "vector_runs": source.vector_runs,
                        "expected_vectors": batch.vector_count,
                        "failure_vector_index": source.failure_vector_index,
                        "guard_pages": len(guard_pages),
                        "guard_addresses": guard_pages,
                        "vector_seed": batch.vector_seed,
                        "first_vector_index": batch.first_vector_index,
                        "vector_count": batch.vector_count,
                        "writable_page_variant": batch.writable_page_variant,
                    }
                    args.output_dir.mkdir(parents=True, exist_ok=True)
                    (args.output_dir / "failure-input.bin").write_bytes(encoded())
                    break
                masked_before = contract_usage.get("masked_only_differences", 0)
                batch_differences = compare_batches(source, target, batch=encoded,
                    source_isas=client.fault_source_isas, contract_usage=contract_usage,
                    observation=observation)
                differences += batch_differences
                if batch_differences:
                    failure = {
                        "stage": "forward_comparison",
                        "status": source.status,
                        "reason": "differential_mismatch",
                        "differences": batch_differences,
                        "first_difference": first_comparison_difference(source, target, batch=encoded, source_isas=client.fault_source_isas, observation=observation),
                        "vector_seed": batch.vector_seed,
                        "first_vector_index": batch.first_vector_index,
                        "vector_count": batch.vector_count,
                        "writable_page_variant": batch.writable_page_variant,
                    }
                    args.output_dir.mkdir(parents=True, exist_ok=True)
                    (args.output_dir / "failure-input.bin").write_bytes(encoded())
                    break
                if ("observation_canary" in input_contract and observation is not None
                        and contract_usage.get("masked_only_differences", 0) > masked_before):
                    probes = tuple(replace(portable, entry_nzcv_xor=nzcv, entry_fpscr_xor=fpscr)
                                   for nzcv, fpscr in observation_perturbations(
                                       observation, portable.function_entry))
                    probe_results = execute_remote_batches(
                        executor, client, tuple(
                            (lambda probe=probe: encode_function_batch(probe),
                             f"sr-b3-observe-f{ordinal:03d}-b{index}-p{n}")
                            for n, probe in enumerate(probes)
                        ),
                        max_pending=remote_workers,
                        progress_callback=lambda done, total: report(
                            "source-observation", done, total, overall_completed=len(evidence),
                            overall_total=len(selected_records),
                        ),
                    )
                    for probe, (result, hit, _) in zip(probes, probe_results, strict=True):
                        cache_hits += int(hit)
                        source_hits += int(hit)
                        probe_input = lambda: encode_function_batch(probe)
                        if (result.status != 0 or result.vector_runs != source.vector_runs or
                                compare_batches(source, result, observation=observation)):
                            failure = {
                                "stage": "source_observation", "status": result.status,
                                "reason": "source_changed_on_entry_perturbation",
                                "entry_nzcv_xor": probe.entry_nzcv_xor,
                                "entry_fpscr_xor": probe.entry_fpscr_xor,
                                "first_difference": first_comparison_difference(
                                    source, result, observation=observation),
                            }
                            args.output_dir.mkdir(parents=True, exist_ok=True)
                            (args.output_dir / "failure-input.bin").write_bytes(probe_input())
                            break
                        observation_canary_vectors += result.vector_runs
                    if failure is not None:
                        break
                vectors += source.vector_runs
                if source.status == SR_FUNCTION_EVENT_LIMIT:
                    vectors += 1
                    cutoff_vectors += 1
                    cutoff_events += cutoff_prefix_length(source, target)
                forward.append((portable, source))
                prepared[index] = (batch, portable, None, guard_pages)
            # Source observations remain available for the complete reverse
            # replay. Target observations and forward transport copies do not.
            del prepared, outcomes, target, encoded, source

        masked_only_differences = contract_usage.get("masked_only_differences", 0)
        if failure is None:
            phase_timings['source_forward_wait_compare_seconds'] += time.monotonic()-phase_started
            phase_started = time.monotonic()
            state["phase"] = "source-reverse"
            reverse = tuple(reversed(forward))
            replays = execute_remote_batches(
                executor,
                client,
                tuple(
                    (lambda portable=portable: encode_function_batch(portable),
                     f"sr-b3-pilot-r{ordinal:03d}-v{index:08x}")
                    for index, (portable, _) in enumerate(reverse)
                ),
                max_pending=remote_workers,
                force_fresh=True,
                progress_callback=lambda done, total: report(
                    "source-reverse", done, total,
                    active_workers=min(remote_workers, max(0, total - done)),
                    overall_completed=len(evidence),
                    overall_total=len(selected_records),
                ),
            )
            for (portable, expected), (replay, hit, _) in zip(reverse, replays, strict=True):
                encoded = lambda portable=portable: encode_function_batch(portable)
                cache_hits += int(hit)
                source_hits += int(hit)
                if not (replay.status == expected.status and replay.vector_runs == expected.vector_runs
                        and (replay.status == 0 or is_cutoff(replay, portable))):
                    failure = {
                        "stage": "source_reverse",
                        "status": replay.status,
                        "vector_runs": replay.vector_runs,
                        "expected_vectors": expected.vector_runs,
                        "failure_vector_index": replay.failure_vector_index,
                    }
                    args.output_dir.mkdir(parents=True, exist_ok=True)
                    (args.output_dir / "failure-input.bin").write_bytes(encoded())
                    break
                replay_differences = compare_batches(expected, replay, batch=encoded,
                    source_isas=client.fault_source_isas, contract_usage=contract_usage,
                    observation=observation)
                differences += replay_differences
                if replay_differences:
                    failure = {
                        "stage": "reverse_comparison",
                        "status": replay.status,
                        "reason": "reverse_replay_mismatch",
                        "differences": replay_differences,
                        "first_difference": first_comparison_difference(expected, replay, batch=encoded, source_isas=client.fault_source_isas, observation=observation),
                    }
                    args.output_dir.mkdir(parents=True, exist_ok=True)
                    (args.output_dir / "failure-input.bin").write_bytes(encoded())
                    break

            del reverse, replays, expected, replay, encoded
        forward.clear()

        phase_timings['source_reverse_wait_compare_seconds'] += time.monotonic()-phase_started
        phase_timings['local_cpu_seconds'] += time.process_time()-function_cpu
        math_cache_after = math_return_cache_info()
        phase_timings['math_return_cache_hits'] += math_cache_after.hits - math_cache_before.hits
        phase_timings['math_return_cache_misses'] += math_cache_after.misses - math_cache_before.misses
        if failure is not None:
            failure_details = failure
            stop_reason = failure.get(
                "reason", f"{failure['stage']}_status_{failure['status']}",
            )
            stopped_at = function_id
            print(
                f"sr-b3-pilot function={ordinal + 1}/{cohort_size} library={library} "
                f"vectors={vectors} status={failure['status']} stage={failure['stage']} decision=FAIL",
                flush=True,
            )
            break

        uncovered = tuple(blocks[index].guest_pc for index in guidance.uncovered_blocks)
        item = function_evidence_record(
            candidate,
            vectors=vectors,
            compared_vectors=vectors,
            covered_blocks=len(guidance.covered_blocks),
            total_blocks=len(blocks),
            differences=(),
            uncovered_blocks=uncovered,
            executed_pc_values=pcs_in_covered_blocks(candidate.exact_pc_values, blocks,
                                                     guidance.covered_blocks),
        )
        item["event_differences"] = differences
        item["unknown_store_memory_comparisons"] = contract_usage.get("store_abort_memory_vectors",0)
        item["masked_only_differences"] = masked_only_differences
        if "observation_canary" in input_contract:
            item["observation_canary_vectors"] = observation_canary_vectors
        item["coverage_rejected_inputs"] = rejected_batches
        if input_profile != context['function_input_profiles'][function_id]:
            item["endless_input_fixture"] = input_profile
        if cutoff_mode:
            item["event_limit_cutoffs"] = dict(vectors=cutoff_vectors, compared_events=cutoff_events,
                                               **({"endless": True} if endless_limits else {}))
        item["input_contract"] = input_contract
        if differences:
            item["decision"] = "FAIL"
            item["reason"] = "differential_mismatch"
        evidence.append(item)
        report(
            "functions", len(evidence), len(selected_records),
            overall_completed=len(evidence), overall_total=len(selected_records),
        )
        print(
            f"sr-b3-pilot function={ordinal + 1}/{cohort_size} library={library} "
            f"vectors={vectors} coverage={len(guidance.covered_blocks)}/{len(blocks)} "
            f"differences={differences} decision={item['decision']}",
            flush=True,
        )
        if item["decision"] != "PASS":
            stop_reason = str(item["reason"])
            stopped_at = function_id
            break
        if cache_hits == hits_before and args.stage_checkpoint_cache is None:
            work_cache.store(work_binding,item,fresh_forward_reverse=True)

    executor.shutdown(wait=True)
    if preparation_pool is not None:
        preparation_pool.shutdown(wait=True, cancel_futures=True)
    if _inherited_pilot_context is None:
        for image in (*coverage_images.values(), *product_images.values()):
            image.restore()

    scope = summarize_scope(
        start=args.start,
        planned=len(selected_records),
        completed=len(evidence),
        stop_reason=stop_reason,
        cohort_mode=args.cohort_mode, cohort_size=cohort_size,
    )
    if scope['scope'] == 'all_s_tier':
        scope['scope'] = plan_summary.get('scope', scope['scope'])
    decision = str(scope["decision"])
    verify_function_build_binding(context)
    summary = {
        "schema_version": 1,
        "decision": decision,
        "scope": scope["scope"],
        "predeclared_pilot_completed": scope["predeclared_pilot_completed"],
        "predeclared_cohort_completed": scope["predeclared_cohort_completed"],
        "plan_identity": plan_summary["artifact_identity"],
        "input_contract": input_contract,
        "functions_completed": len(evidence),
        "functions_planned": len(selected_records),
        "exact_pcs": sum(int(item["exact_pcs"]) for item in evidence),
        "vectors": sum(int(item["vectors"]) for item in evidence),
        "unknown_store_memory_comparisons": sum(item.get("unknown_store_memory_comparisons",0) for item in evidence),
        "differential_differences": (
            sum(int(item["event_differences"]) for item in evidence)
            + int((failure_details or {}).get("differences", 0))
        ),
        "functions_with_uncovered_blocks": sum(bool(item["coverage"]["uncovered_blocks"]) for item in evidence),
        "masked_only_differences": sum(item["masked_only_differences"] for item in evidence),
        **({"observation_canary_vectors": sum(item["observation_canary_vectors"] for item in evidence)}
           if "observation_canary" in input_contract else {}),
        "stop_reason": stop_reason,
        "stopped_at": stopped_at,
        "failure": failure_details,
        "remote_workers": remote_workers,
        "preparation_workers": args.preparation_workers,
        "setup_seconds": state["setup_seconds"],
        "setup_timings": context.get('setup_timings',{}),
        "initialization_cache": context.get('initialization_cache',{}),
        "preparation_cache_hits": context.get('preparation_cache_hits',0),
        "preparation_backend": context.get('preparation_backend'),
        "cache_hits": cache_hits,
        "source_cache_hits": source_hits,
        "validated_work_hits": work_hits,
        "cache_read_policy": args.cache_read_policy,
        "cache_storage": work_cache.snapshot(),
        "phase_timings": dict(phase_timings),
        "http_operations": getattr(client,'http_snapshot',lambda:{})(),
        "elapsed_seconds": round(time.monotonic() - start, 3),
        "artifact_identity": stable_digest({"evidence": evidence}),
    }
    args.output_dir.mkdir(parents=True, exist_ok=True)
    if context.get("ledger_build_binding") is not None:
        summary["ledger_build_binding"] = context["ledger_build_binding"]
    write_jsonl(args.output_dir / "pilot-evidence.jsonl", evidence)
    write_json(args.output_dir / "pilot-summary.json", summary)
    report(
        "complete", len(evidence), len(selected_records),
        overall_completed=len(evidence), overall_total=len(selected_records),
    )
    label = "sr-b3-pilot" if scope["scope"] == "frozen_pilot" else "sr-b3-diagnostic"
    print(
        f"{label}={decision} functions={len(evidence)}/{len(selected_records)} "
        f"vectors={summary['vectors']} differences={summary['differential_differences']} "
        f"reason={stop_reason}"
    )
    return 0 if decision == "PASS" else 2


def main() -> int:
    args = parser().parse_args()
    state: dict[str, Any] = {"evidence": [], "phase": "setup"}
    started = time.monotonic()
    try:
        return run_pilot(args, state)
    except (Exception, SystemExit) as failure:
        if isinstance(failure, SystemExit) and not state.get("owns_output"):
            raise
        worker_lost = is_worker_loss(failure)
        # Preserve completed records on transport/setup failures too. Never
        # turn a missing remote result into reusable successful evidence.
        evidence = state["evidence"]
        planned = state.get("functions_planned", args.limit or 300)
        causes = []
        cause = failure.__cause__
        while cause is not None and len(causes) < 4:
            causes.append(type(cause).__name__)
            cause = cause.__cause__
        summary = {
            "schema_version": 1, "decision": "FAIL",
            "scope": ("affected_functions" if getattr(args, "cohort_mode", "pilot") == "affected" else
                      "all_s_tier" if getattr(args, "cohort_mode", "pilot") == "all-s-tier"
                      else "frozen_pilot" if args.start == 0 and planned == 300 else "diagnostic_slice"),
            "predeclared_pilot_completed": False,
            "predeclared_cohort_completed": False,
            "input_contract": state.get("input_contract"),
            "functions_completed": len(evidence), "functions_planned": planned,
            "exact_pcs": sum(int(item["exact_pcs"]) for item in evidence),
            "vectors": sum(int(item["vectors"]) for item in evidence),
            "differential_differences": sum(int(item["event_differences"]) for item in evidence),
            "functions_with_uncovered_blocks": sum(bool(item["coverage"]["uncovered_blocks"]) for item in evidence),
            "masked_only_differences": sum(item["masked_only_differences"] for item in evidence),
            "stop_reason": "worker_lost" if worker_lost else "runner_exception",
            "stopped_at": state.get("function_id"),
            "failure": {"stage": state["phase"], "error_type": type(failure).__name__, "message": str(failure), "cause_types": causes},
            "remote_workers": state.get("remote_workers", args.workers),
            "preparation_workers": state.get("preparation_workers"),
            "setup_seconds": state.get("setup_seconds"),
            "cache_hits": 0,  # Fresh policy cannot return cache hits.
            "elapsed_seconds": round(time.monotonic() - started, 3),
            "artifact_identity": stable_digest({"evidence": evidence}),
        }
        if state.get("target_failure"):
            summary["failure"].update(state["target_failure"])
        args.output_dir.mkdir(parents=True, exist_ok=True)
        write_jsonl(args.output_dir / "pilot-evidence.jsonl", evidence)
        write_json(args.output_dir / "pilot-summary.json", summary)
        if not args.no_remote_progress:
            ProgressReporter(script_name="sr-function-pilot", server=args.progress_server).report(
                stage="sr-b3-pilot", phase="failed:" + state["phase"],
                stage_current=state.get("function_ordinal", 0),
                stage_total=state.get("cohort_size", planned),
                items_completed=len(evidence), items_total=planned,
            )
        print(f"sr-b3-pilot=FAIL functions={len(evidence)}/{planned} phase={state['phase']} reason={type(failure).__name__}")
        return WORKER_TEMPFAIL if worker_lost else 2
    finally:
        for name in ("preparation_pool", "remote_executor"):
            executor = state.get(name)
            if executor is not None:
                executor.shutdown(wait=True, cancel_futures=True)


if __name__ == "__main__":
    sys.exit(main())

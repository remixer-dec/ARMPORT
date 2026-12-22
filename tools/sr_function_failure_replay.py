#!/usr/bin/env python3
"""Replay a retained B3 coverage input on current product/coverage bytes.

This is a narrow diagnosis, never campaign acceptance. Only the declared
function-generator version is refreshed; input coordinates/pages stay exact.
--plan-stack additionally declares a literal-sized stack before execution.
--first-vector-index/--vector-seed declare a diagnostic coordinate mutation
only after reconstruction of the retained original input succeeds.
The original rejected artifact is never rewritten. --source additionally
compares fresh independent native ARM execution with product bytes.
"""

from __future__ import annotations

import argparse
import ctypes
from dataclasses import replace
import os
from pathlib import Path
import re
import struct
import subprocess

from armport.errors import InputError
from armport.io import read_jsonl, write_json
from armport.progress_reporting import ProgressReporter
from armport.sr_b3 import (
    build_real_batch, load_prelinked_pages, load_target_boundaries,
    plan_function_stack,
    source_call_returns,
    load_target_map_index, source_fault_alignments, bind_target_pc_map,
)
from armport.sr_coverage_fn import SrCoverageCounters, load_retained_coverage_input
from armport.sr_target_fn import NativeFunctionTargetRunner, SrProductFunctionImage, SrTargetPcRange
from armport.sr_vectors import SR_FUNCTION_VECTOR_GENERATOR_VERSION
from armport.sr_function_abi import (
    SrFunctionIntercept, SR_FUNCTION_INPUT_MAGIC, SR_FUNCTION_ABI_VERSION,
    SR_FUNCTION_GENERATED_CONTENT, SR_FUNCTION_GUARD_CONTENT, SrFunctionPage,
)
from armport.sr_verify_fn import (
    SrFunctionHttpClient, load_function_candidates, encode_function_batch,
    add_target_fault_guards, SR_FUNCTION_INPUT_PROFILES, SR_FUNCTION_MAX_OUTPUT_BYTES,
    parse_function_output, compare_function_results, load_observation_contracts,
    observation_contract_label,
)
try:
    from .sr_function_pilot_run import spec, load_blocks, target_bindings, composed_target_bindings, compare_batches, first_comparison_difference, COVERAGE_CPU_BUDGET_US
except ImportError:
    from sr_function_pilot_run import spec, load_blocks, target_bindings, composed_target_bindings, compare_batches, first_comparison_difference, COVERAGE_CPU_BUDGET_US


def saved_input_profile(header):
    for name, flag in SR_FUNCTION_INPUT_PROFILES.items():
        if header[4] == flag:
            return name
    raise InputError('failure input has an unsupported fixture profile')


def source_diagnostic_summary(result, expected_status, hit, seconds, input_profile, exact_pcs):
    reproduced = result.status == expected_status and not hit
    return dict(scope="diagnostic_only", decision="REPRODUCED" if reproduced else "DIFFERENT_STATUS",
                expected_status=expected_status, source_status=result.status,
                source_vectors=result.vector_runs, failure_vector_index=result.failure_vector_index,
                cache_hit=hit, seconds=seconds, input_profile=input_profile,
                exact_pcs_promoted=0, exact_pcs_planned=exact_pcs)


def comparison_context(reference, actual, *, observation=None):
    """Retain bounded event/state diagnostics for the first failing vector."""
    for expected, observed in zip(reference.results, actual.results):
        differences = compare_function_results(expected, observed, observation=observation)
        if not differences:
            continue
        def events(result):
            return [dict(kind=e.kind, target=e.target, resume_address=e.resume_address,
                         arguments=e.arguments, sp=e.sp, nzcv=e.nzcv)
                    for e in result.events[:8]]
        return dict(vector_index=expected.vector_index,
                    source_events=events(expected), target_events=events(observed),
                    differences=[dict(event_index=d.event_index, field=d.field,
                                      reference=repr(d.reference)[:512],
                                      target=repr(d.target)[:512]) for d in differences[:24]])
    return None


def saved_batch_bindings(encoded: bytes | bytearray, candidate):
    """Recover retained roles/content only after exact table/function binding.

    This parser does not accept or execute the artifact; callers still require
    complete byte-for-byte reconstruction under the declared input contract.
    """
    if len(encoded) < 128:
        raise ValueError("saved function batch is truncated")
    h = struct.unpack_from("<16I2Q12I", encoded)
    if (h[0] != SR_FUNCTION_INPUT_MAGIC or h[1] != SR_FUNCTION_ABI_VERSION or h[2] != 128
        or h[3] != len(encoded) or (h[8] & ~1) != (candidate.entry & ~1)
        or h[9] != candidate.entry or h[10] != candidate.entry + candidate.code_size
        or h[18] != 128 or h[19] != 128 + h[13]*16
        or h[20] != h[19] + h[14]*16 or h[21] != h[20] + h[15]*4
        or h[21] > len(encoded)):
        raise ValueError("saved function/table binding differs")
    contents = {}
    previous_end = 0
    for index in range(h[13]):
        address,size,permissions,offset = struct.unpack_from('<4I',encoded,h[18]+index*16)
        if (size == 0 or size % 4096 or address % 4096 or address < previous_end
            or address + size > 0x100000000 or permissions & ~7):
            raise ValueError("saved page descriptor is invalid")
        previous_end = address + size
        if offset in (SR_FUNCTION_GENERATED_CONTENT, SR_FUNCTION_GUARD_CONTENT):
            continue
        if offset < h[21] or offset + size > len(encoded):
            raise ValueError("saved page content is truncated")
        contents[address] = bytes(encoded[offset:offset+size])
    try:
        roles = tuple(SrFunctionIntercept(*struct.unpack_from('<4I',encoded,h[19]+index*16))
                      for index in range(h[14]))
    except InputError as exc:
        raise ValueError("saved intercept is invalid") from exc
    return roles, contents


def restore_retained_guards(batch, encoded):
    """Restore source-reservation guards; canonical page bytes still rebind.

    The campaign adds guards after target discovery, so they are absent from
    the prelinked baseline. Only inaccessible, content-free additions qualify.
    The caller must still require exact re-encoding of the complete input.
    """
    header = struct.unpack_from('<16I2Q12I', encoded)
    pages = list(batch.pages)
    for index in range(header[13]):
        address, size, permissions, offset = struct.unpack_from('<4I', encoded, header[18]+index*16)
        if offset != SR_FUNCTION_GUARD_CONTENT:
            continue
        if permissions or any(address < p.guest_address+p.byte_count and p.guest_address < address+size
                              for p in pages):
            raise InputError('failure input guard overlaps canonical memory or has permissions')
        pages.append(SrFunctionPage(address, None, size=size, permissions=0, guard=True))
    return replace(batch, pages=tuple(sorted(pages, key=lambda p:p.guest_address)))


def owner_guest_base(assembly, guest_entry):
    """Derive RVA coordinates from the owner's emitted entry branch."""
    entry = re.search(r'^sr_f_' + f'{guest_entry:08x}' + r':\s*$', assembly, re.M)
    branch = re.search(r'^b \.Lg_([0-9a-fA-F]{8})\s*$', assembly[entry.end():], re.M) if entry else None
    if branch is None:
        raise InputError('diagnostic owner lacks a source-bound entry branch')
    rva = int(branch[1], 16)
    if rva > (guest_entry & ~1) or not re.search(r'^\.Lg_' + branch[1] + r':\s*$', assembly, re.M):
        raise InputError('diagnostic owner entry coordinates differ')
    return (guest_entry & ~1)-rva


def diagnostic_owner(assembly, directory, guest_entry, dependencies=()):
    """Link one rebuilt owner for fault diagnosis; callees deliberately trap.

    This cannot replace a canonical image or qualify a function that calls a
    callee. Local assembly labels bind the exact guest fault coordinates.
    """
    from elftools.elf.elffile import ELFFile
    try:
        from .sr_function_target_link import undefined_symbols, stub_source
    except ImportError:
        from sr_function_target_link import undefined_symbols, stub_source
    guest_base = owner_guest_base(assembly.read_text(), guest_entry)
    obj, stubs, product = (directory/name for name in ('owner.o', 'owner-stubs.s', 'owner.so'))
    subprocess.run(['aarch64-linux-gnu-as', '-L', '-o', str(obj), str(assembly)], check=True)
    objects = [obj]
    for index, path in enumerate(dependencies):
        target = directory/('owner-dependency-%d.o' % index)
        subprocess.run(['aarch64-linux-gnu-as', '-L', '-o', str(target), str(path)], check=True)
        objects.append(target)
    unresolved = undefined_symbols(tuple(objects), 'aarch64-linux-gnu-nm')
    # nm -u reports cross-object references too; the linker resolves those.
    defined = subprocess.run(['aarch64-linux-gnu-nm', '--defined-only', *map(str, objects)],
        check=True, capture_output=True, text=True).stdout
    unresolved -= {line.split()[-1] for line in defined.splitlines() if len(line.split()) >= 3}
    policy = 'sr_rt_region_cache_enabled' in unresolved
    stubs.write_text(stub_source(tuple(sorted(unresolved-{'sr_rt_region_cache_enabled'})), region_policy=policy))
    subprocess.run(['gcc', '-shared', '-fPIC', '-nostdlib', '-Wl,-Bsymbolic,--no-undefined,--discard-none,--build-id=none',
                    *map(str, objects), str(stubs), '-o', str(product)], check=True)
    image = ctypes.CDLL(str(product.resolve()))
    name = f'sr_f_{guest_entry:08x}'
    entry = int(ctypes.cast(getattr(image, name), ctypes.c_void_p).value)
    with product.open('rb') as handle:
        symbols = {s.name:s['st_value'] for s in ELFFile(handle).get_section_by_name('.symtab').iter_symbols()}
    base = entry-symbols[name]
    ranges = tuple(sorted((SrTargetPcRange(base+start,base+symbols['.Lge_'+label[4:]],
                    guest_base+int(label[4:],16))
        for label,start in symbols.items() if label.startswith('.Lg_') and '.Lge_'+label[4:] in symbols
        and start < symbols['.Lge_'+label[4:]]), key=lambda p:p.host_start))
    if not ranges:
        raise InputError('diagnostic owner lacks complete local fault coordinates')
    return image, entry, ranges


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--input", type=Path, required=True)
    parser.add_argument("--library", required=True, metavar="NAME:PACKETS:EMIT:TARGET_LINK:COVERAGE")
    parser.add_argument("--prelinked-dir", type=Path, required=True)
    parser.add_argument("--target-runner", type=Path, required=True)
    parser.add_argument("--source", action="store_true")
    parser.add_argument('--owner-assembly', type=Path,
                        help='diagnostic only: rebuild one faulting owner; any callee execution traps')
    parser.add_argument('--owner-dependency-assembly', type=Path, action='append', default=[],
                        help='diagnostic only: source-bound rebuilt dependency of --owner-assembly')
    parser.add_argument('--native-owner', action='append', default=[], metavar='FUNCTION_ID',
                        help='diagnostic only: execute this generated helper body on both architectures')
    parser.add_argument("--source-only", action="store_true",
                        help="diagnose retained input on fresh original ARM even when target coverage cannot complete")
    parser.add_argument("--expected-source-status", type=int, choices=range(8), default=0,
                        help="source-only expected status; matching resource failure is diagnostic, never acceptance")
    parser.add_argument("--refresh-call-returns", action="store_true",
                        help="redeclare decoded link return sites after validating the retained contract")
    parser.add_argument("--plan-stack", action="store_true",
                        help="apply the same pre-execution library stack-sizing rule as the campaign")
    parser.add_argument('--stack-bytes', type=int,
                        help='explicit diagnostic stack geometry after exact retained-byte validation')
    parser.add_argument('--first-vector-index', type=lambda s:int(s,0),
                        help='explicit diagnostic input-coordinate mutation after retained-byte validation')
    parser.add_argument('--vector-seed', type=lambda s:int(s,0),
                        help='explicit diagnostic input-seed mutation after retained-byte validation')
    parser.add_argument('--max-wall-time-ms',type=int,
                        help='explicit source diagnostic job deadline; timeout never qualifies as equivalence')
    parser.add_argument('--source-stop-at', type=lambda value: int(value, 0),
                        help='diagnostic only: capture original ARM state before a decoded source instruction')
    parser.add_argument('--math-admission-only', action='store_true',
                        help='read-only preview of the statically indexed abstract-math input contract')
    parser.add_argument('--input-profile',choices=tuple(SR_FUNCTION_INPUT_PROFILES),
                        help='explicit diagnostic fixture selection after retained-byte validation')
    parser.add_argument('--synthetic-call-links', action='store_true',
                        help='refresh source-proved A32 synthesized links after exact retained validation')
    parser.add_argument('--refresh-owned-continuations', action='store_true',
                        help='diagnostic only: remove continuation-only roles decoded by the active owner')
    parser.add_argument('--import-veneers', action='store_true',
                        help='replay source-proved import veneer register effects on the target')
    parser.add_argument('--max-output-bytes',type=int,
                        help='explicit diagnostic resource-budget refresh after exact retained-byte validation')
    parser.add_argument("--endpoint", default=os.environ.get("ARMPORT_ENDPOINT"))
    parser.add_argument("--cache", type=Path, default=Path("armport-workspace/cache/sr-function-results"))
    parser.add_argument("-o", "--output-dir", type=Path, required=True)
    args = parser.parse_args()
    if args.source_stop_at is not None and not args.source_only:
        parser.error('--source-stop-at requires --source-only; it never qualifies a product')
    if args.native_owner and args.owner_assembly:
        parser.error('native helper composition requires canonical product bodies')
    if args.owner_dependency_assembly and not args.owner_assembly:
        parser.error('--owner-dependency-assembly requires --owner-assembly')
    if args.max_output_bytes is not None and not 96 <= args.max_output_bytes <= SR_FUNCTION_MAX_OUTPUT_BYTES:
        parser.error('output budget must be 96..67108864 bytes')
    if args.output_dir.exists():
        parser.error("new diagnostic namespace required")
    args.output_dir.mkdir(parents=True)
    reporter = ProgressReporter(script_name='sr-retained-function-diagnosis')
    reporter.report(phase='reconstruct retained source input', progress=0)
    name, packets, emit, target_link, coverage = spec(args.library)
    raw = bytearray(load_retained_coverage_input(args.input))
    header = struct.unpack_from("<16I2Q12I", raw)
    candidates = load_function_candidates(library=name, packets=packets, emit_library_dir=emit)
    matches = [c for c in candidates if c.entry == header[9]]
    if len(matches) != 1:
        raise InputError("failure input primary function is not unique")
    candidate = matches[0]
    # Whole-program math indexing needs every packet. Ordinary retained-input
    # diagnosis needs one owner; retaining the complete decoded image can exceed
    # the memory available to the diagnostic before any execution starts.
    packet_records = tuple(read_jsonl(packets)) if args.math_admission_only else None
    requested_owners = {candidate.function_id, *args.native_owner}
    candidate_by_owner = {c.function_id:c for c in candidates}
    if not requested_owners <= candidate_by_owner.keys():
        raise InputError('diagnostic native owner is not a generated function in this library')
    owner_packets = {}
    for p in (read_jsonl(packets) if packet_records is None else packet_records):
        if p['function_id'] in requested_owners:
            owner_packets[p['function_id']] = p
            if len(owner_packets) == len(requested_owners):
                break
    if requested_owners != owner_packets.keys():
        raise InputError('diagnostic native owner lacks a source packet')
    packet = owner_packets[candidate.function_id]
    source, _ = saved_batch_bindings(raw, candidate)
    original_stack_bytes = header[23] - header[22]
    batch = build_real_batch(candidate, packet, pages=load_prelinked_pages(args.prelinked_dir, stack_bytes=original_stack_bytes),
                             intercepts=source, vector_seed=header[16], first_vector_index=header[17],
                             vector_count=header[12], max_events_per_vector=header[26], stack_bytes=original_stack_bytes)
    batch = replace(batch, input_profile=saved_input_profile(header))
    batch = replace(batch, max_output_bytes=header[27])
    batch = restore_retained_guards(batch, raw)
    repaired_returns = batch.call_returns
    if args.refresh_call_returns or args.source_only or args.synthetic_call_links:
        retained_returns = struct.unpack_from('<' + str(header[15]) + 'I', raw, header[20])
        # A retained native-owner composition has qualified helper return
        # sites outside the primary owner. Source-only diagnosis preserves
        # those declarations byte-for-byte; it never claims qualification.
        batch = replace(batch, call_returns=retained_returns)
    struct.pack_into("<I", raw, 5*4, SR_FUNCTION_VECTOR_GENERATOR_VERSION)
    if encode_function_batch(batch) != raw:
        raise InputError("failure input differs beyond declared generator version")
    if args.math_admission_only:
        from armport.sr_b3 import build_source_intercept_index
        from armport.sr_math_input_contracts import build_constraint_index, inadmissible_return, MATH_INPUT_POLICY
        from armport.sr_vectors import NativeVectorGenerator
        boundaries = load_target_boundaries(args.prelinked_dir, target_link)
        index = build_constraint_index({(name, c.function_id): c for c in candidates},
            {p['function_id']: p for p in packet_records},
            build_source_intercept_index((emit,), args.prelinked_dir), {name: boundaries})
        constraints = index[(name, candidate.function_id)]
        violation = inadmissible_return(NativeVectorGenerator(args.target_runner), constraints, batch)
        write_json(args.output_dir/'math-admission-preview.json', dict(scope='diagnostic_only',
            policy=MATH_INPUT_POLICY, decision='REJECTED_INPUT' if violation else 'ADMISSIBLE',
            fixed_event_constraints=len(constraints), violation=violation, exact_pcs_promoted=0))
        print('sr-math-admission=%s constraints=%d reason=%s promotion=0/%d' % (
            'REJECTED_INPUT' if violation else 'ADMISSIBLE', len(constraints),
            violation['reason'] if violation else 'NONE', len(candidate.exact_pc_values)))
        return 0
    if args.synthetic_call_links:
        # Keep helper declarations from the exact retained batch. Add only
        # the current owner's newly source-proved architectural link sites.
        batch = replace(batch, call_returns=tuple(sorted(set(batch.call_returns) | set(
            source_call_returns(candidate, packet, synthetic_call_links=True)))))
        repaired_returns = batch.call_returns
        raw = bytearray(encode_function_batch(batch))
    if args.refresh_owned_continuations:
        from armport.sr_b3 import build_source_intercept_index
        owned = build_source_intercept_index((emit,), args.prelinked_dir).owned_continuations(
            ((candidate.function_id, candidate.entry, packet),))
        source = tuple(item for item in source
                       if (item.guest_address & ~1, item.isa) not in owned)
        batch = replace(batch, intercepts=source)
        raw = bytearray(encode_function_batch(batch))
    if args.input_profile is not None:
        batch = replace(batch,input_profile=args.input_profile)
        raw = bytearray(encode_function_batch(batch))
    if args.first_vector_index is not None or args.vector_seed is not None:
        batch = replace(batch,
                        first_vector_index=(batch.first_vector_index if args.first_vector_index is None
                                            else args.first_vector_index),
                        vector_seed=batch.vector_seed if args.vector_seed is None else args.vector_seed)
        raw = bytearray(encode_function_batch(batch))
    if args.max_output_bytes is not None:
        batch = replace(batch,max_output_bytes=args.max_output_bytes)
        raw = bytearray(encode_function_batch(batch))
    if args.refresh_call_returns:
        batch = replace(batch, call_returns=repaired_returns)
        raw = bytearray(encode_function_batch(batch))
    stack_plan = None
    if args.plan_stack:
        stack_plan = plan_function_stack(tuple(read_jsonl(packets)))
        batch = replace(batch, pages=load_prelinked_pages(args.prelinked_dir, stack_bytes=stack_plan["stack_bytes"]),
                        stack_high=stack_plan["stack_high"])
        raw = bytearray(encode_function_batch(batch))
    if args.stack_bytes is not None:
        pages = load_prelinked_pages(args.prelinked_dir, stack_bytes=args.stack_bytes)
        batch = replace(batch, pages=pages, stack_high=batch.stack_low + args.stack_bytes)
        raw = bytearray(encode_function_batch(batch))
    if args.source_stop_at is not None:
        isa = 1 if packet['source_isa'] == 'arm' else 2
        instruction_addresses = {candidate.entry + instruction['offset']
                                 for instruction in packet['instructions']}
        address = args.source_stop_at & ~1
        if address not in instruction_addresses:
            raise InputError('source diagnostic stop must name a decoded owner instruction')
        if any((item.guest_address & ~1) == address for item in batch.intercepts):
            raise InputError('source diagnostic stop overlaps an existing interception')
        if address % 4:
            raise InputError('source diagnostic sentinel requires four-byte alignment')
        # Relocate the existing terminal sentinel: unlike a callee interception,
        # it does not require LR to be an architectural call return. Abstract
        # callees may clobber LR. This also changes the diagnostic initial LR;
        # it is an explicit input mutation, never an equivalence observation.
        stop = SrFunctionIntercept(address, isa, 4, address)
        retained = tuple(item for item in batch.intercepts if item.intercept_kind != 4)
        batch = replace(batch, return_sentinel=address,
            intercepts=tuple(sorted((*retained, stop),
                key=lambda item: (item.guest_address & ~1, item.isa))))
        raw = bytearray(encode_function_batch(batch))
    native_owners = tuple(sorted(requested_owners)) if args.native_owner else (candidate.function_id,)
    if args.native_owner:
        from armport.sr_b3 import build_source_intercept_index
        index = build_source_intercept_index((emit,), args.prelinked_dir)
        owners = tuple((o,candidate_by_owner[o].entry,owner_packets[o]) for o in native_owners)
        excluded = frozenset().union(*(index.owner_keys.get(o, ()) for o in native_owners))
        excluded |= index.owned_continuations(owners)
        # Keep every retained role outside the declared owners, including
        # other libraries and terminal contracts. Add helpers' real SVC sites.
        roles = {(i.guest_address & ~1,i.isa):i for i in batch.intercepts
                 if (i.guest_address & ~1,i.isa) not in excluded}
        for _,entry,owner_packet in owners:
            for i in index._svc_entries(entry,owner_packet):
                key = (i.guest_address & ~1,i.isa)
                if key in roles and roles[key] != i:
                    raise InputError('diagnostic helper source roles conflict')
                roles[key] = i
        source = tuple(roles[k] for k in sorted(roles))
        returns = tuple(sorted({r for _,entry,owner_packet in owners for r in source_call_returns(
            candidate_by_owner[owner_packet['function_id']],owner_packet,
            synthetic_call_links=args.synthetic_call_links)}))
        batch = replace(batch,intercepts=source,call_returns=returns)
        raw = bytearray(encode_function_batch(batch))
    (args.output_dir / "replay-input.bin").write_bytes(raw)
    if args.source_only:
        reporter = ProgressReporter(script_name='sr-retained-source-diagnosis')
        reporter.report(stage='retained source input', phase='fresh ARM32', progress=0)
        client = SrFunctionHttpClient(args.endpoint, os.environ["ARMPORT_TOKEN"], args.cache,
                                      cache_read_policy="fresh")
        try:
            output, hit, seconds = client.execute(raw, run_label="sr-b3-retained-source-diagnostic", raw_result=True,
                                                  max_wall_time_ms=args.max_wall_time_ms)
            (args.output_dir / 'source-output.bin').write_bytes(output)
            result = parse_function_output(output)
        except InputError as exc:
            write_json(args.output_dir/'source-diagnostic-summary.json',dict(scope='diagnostic_only',decision='FAIL',
                stage='source_job',error_type=type(exc).__name__,error=str(exc),input_profile=batch.input_profile,
                max_wall_time_ms=args.max_wall_time_ms,exact_pcs_promoted=0,
                exact_pcs_planned=len(candidate.exact_pc_values)))
            print(f'sr-b3-source-diagnostic=FAIL stage=source_job error={type(exc).__name__} promotion=0/{len(candidate.exact_pc_values)}')
            return 2
        finally:
            client.close_idle_connections()
            reporter.report(stage='retained source input', phase='diagnosis complete', progress=100)
        summary = source_diagnostic_summary(result, args.expected_source_status, hit, seconds,
                                            batch.input_profile, len(candidate.exact_pc_values))
        wire = struct.unpack_from('<16IQ6I', output)
        summary.update(retained_events=wire[6],retained_memory_changes=wire[7],
                       original_first_vector_index=header[17],first_vector_index=batch.first_vector_index,
                       output_bytes=len(output),
                       original_max_output_bytes=header[27],max_output_bytes=batch.max_output_bytes,
                       events=sum(len(x.events) for x in result.results),
                       memory_changes=sum(len(x.final.memory_delta)+sum(len(e.memory_delta) for e in x.events)
                                          for x in result.results))
        if args.source_stop_at is not None:
            summary['source_stop_at'] = args.source_stop_at
            summary['stop_reached'] = bool(result.results) and all(
                item.final.guest_pc == (args.source_stop_at & ~1) for item in result.results)
        write_json(args.output_dir / "source-diagnostic-summary.json", summary)
        print("sr-b3-source-diagnostic=%s status=%s vectors=%s hits=%s promotion=0/%s" % (
            summary['decision'], result.status, result.vector_runs, int(hit), len(candidate.exact_pc_values)))
        return 0 if summary['decision'] == 'REPRODUCED' else 2
    runner = NativeFunctionTargetRunner(args.target_runner)
    owner = diagnostic_owner(args.owner_assembly, args.output_dir, candidate.entry,
                             args.owner_dependency_assembly) if args.owner_assembly else None
    boundaries = load_target_boundaries(args.prelinked_dir, target_link)
    veneers = None
    if args.import_veneers:
        from armport.sr_import_veneers import ImportVeneerIndex, IMPORT_VENEER_POLICY
        if runner.import_veneer_version != 1:
            raise InputError('SR_IMPORT_VENEER: updated target runner required')
        page_contents = {page.guest_address: page.contents for page in batch.pages
                         if page.contents is not None}
        veneers = ImportVeneerIndex(page_contents, {name: boundaries})
    maps = load_target_map_index(emit)
    observation = load_observation_contracts(emit)(candidate.function_id)
    blocks = load_blocks(coverage / "coverage-map.jsonl.gz")[candidate.function_id]
    summary = {"scope": "diagnostic_only", "vector_generator_version": SR_FUNCTION_VECTOR_GENERATOR_VERSION,
               "call_returns_refreshed": args.refresh_call_returns,
               "original_generator_version": header[5], "exact_pcs_planned": len(candidate.exact_pc_values),
               "stack_fixture": stack_plan, "original_stack_bytes": original_stack_bytes,
               "observation_contract": observation_contract_label(emit),
               "exact_pcs_promoted": 0, "source_validation": "NOT_RUN"}
    if args.synthetic_call_links:
        from armport.sr_b3 import SYNTHETIC_CALL_LINK_POLICY
        summary['synthetic_call_link_policy'] = SYNTHETIC_CALL_LINK_POLICY
    if args.native_owner:
        summary['native_owners'] = list(native_owners)
    if veneers is not None:
        summary['import_veneer_policy'] = IMPORT_VENEER_POLICY
    for label, path in (("coverage", coverage / "coverage-intercept.so"),
                        ("product", target_link / "product-intercept.so")):
        reporter.report(phase='execute retained '+label, progress=50 if label == 'coverage' else 75)
        image = SrProductFunctionImage(path, emit / "entries.jsonl", runner,
                                       instrumented=label == 'coverage')
        try:
            context = dict(candidates={(name,o):candidate_by_owner[o] for o in native_owners},
                packets=owner_packets,target_boundaries={name:boundaries},
                target_maps={name:maps},native_helpers=True if args.native_owner else None,
                import_veneers=veneers,input_contract={})
            entry, bindings, native_entries = composed_target_bindings(context,image,name,
                candidate.function_id,native_owners,source,args.prelinked_dir,emit)
            pc_map = () if label == 'coverage' else tuple(sorted((item
                for o in native_owners for item in bind_target_pc_map(maps,
                    image.primary_by_function[o].symbol,image.primary_by_function[o].host_address,
                    source_fault_alignments(owner_packets[o],candidate_by_owner[o].entry,
                        page_contents={p.guest_address:p.contents for p in batch.pages if p.contents is not None}))),
                key=lambda item:item.host_start))
            if label == 'product' and owner is not None:
                _, entry, pc_map = owner
                bindings = ()
                summary['diagnostic_owner'] = dict(callees='declared_dependencies_then_unsupported_traps',
                    source=str(args.owner_assembly), dependencies=list(map(str,args.owner_dependency_assembly)))
            if label == "coverage":
                counters = SrCoverageCounters(image.native_library, blocks)
                counters.reset()
            result = runner.execute(raw, function_entry=entry, intercepts=bindings, pc_map=pc_map,
                native_entries=native_entries,
                coverage_cpu_budget_us=COVERAGE_CPU_BUDGET_US if label == 'coverage' else 0)
            summary[label] = {"status":result.status, "vectors":result.vector_runs,
                              "seconds":round(result.elapsed_nanoseconds/1e9, 6),
                              "failure_context":runner.last_failure_context}
            if result.status != 0 or result.vector_runs != batch.vector_count:
                summary["decision"] = "FAIL"
                break
            if label == "coverage":
                summary["covered_blocks"] = len(counters.covered())
                summary["total_blocks"] = len(blocks)
            elif args.source:
                guarded = add_target_fault_guards(batch, result)
                encoded = encode_function_batch(guarded)
                if guarded is not batch:
                    result = runner.execute(encoded, function_entry=entry, intercepts=bindings, pc_map=pc_map,
                                            native_entries=native_entries)
                (args.output_dir / "source-input.bin").write_bytes(encoded)
                from armport.sr_function_fault_contract import store_abort_source_isas, STORE_ABORT_MEMORY_POLICY
                source_isas = store_abort_source_isas(tuple((candidate_by_owner[o].entry,owner_packets[o])
                                                           for o in native_owners))
                client = SrFunctionHttpClient(args.endpoint, os.environ["ARMPORT_TOKEN"], args.cache,
                    cache_read_policy="fresh", fault_source_isas=source_isas)
                expected, hit, seconds = client.execute(encoded, run_label="sr-b3-retained-failure-replay")
                differences = compare_batches(expected, result, batch=encoded, source_isas=source_isas,
                                              observation=observation)
                summary['abort_memory_contract'] = STORE_ABORT_MEMORY_POLICY
                summary['raw_difference_count'] = compare_batches(expected, result)
                passed = expected.status == result.status == 0 and expected.vector_runs == batch.vector_count and not differences
                summary["source_validation"] = "PASS" if passed else "FAIL"
                summary["source"] = {"status":expected.status, "vectors":expected.vector_runs,
                                     "cache_hit":hit, "seconds":round(seconds, 6), "differences":differences,
                                     "first_difference":first_comparison_difference(expected, result, batch=encoded, source_isas=source_isas, observation=observation) if differences else None}
                if differences:
                    summary["comparison_context"] = comparison_context(expected, result, observation=observation)
                summary["decision"] = "PASS" if passed else "FAIL"
        finally:
            image.restore()
    summary.setdefault("decision", "PASS")
    write_json(args.output_dir / "failure-replay-summary.json", summary)
    reporter.report(phase='retained diagnosis '+summary['decision'], progress=100)
    print(f"sr-b3-failure-replay={summary['decision']} source={summary['source_validation']} "
          f"coverage_status={summary['coverage']['status']} product_status={summary.get('product',{}).get('status','NOT_RUN')} "
          f"blocks={summary.get('covered_blocks',0)}/{len(blocks)} exact_pc_promotion=0/{len(candidate.exact_pc_values)}")
    return 0 if summary["decision"] == "PASS" else 2


if __name__ == "__main__":
    raise SystemExit(main())

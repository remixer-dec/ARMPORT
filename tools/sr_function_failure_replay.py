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
from dataclasses import replace
import os
from pathlib import Path
import struct

from armport.errors import InputError
from armport.io import read_jsonl, write_json
from armport.sr_b3 import (
    build_real_batch, load_prelinked_pages, load_target_boundaries,
    plan_function_stack,
    source_call_returns,
    load_target_map_index, source_fault_alignments, bind_target_pc_map,
)
from armport.sr_coverage_fn import SrCoverageCounters, load_retained_coverage_input
from armport.sr_target_fn import NativeFunctionTargetRunner, SrProductFunctionImage
from armport.sr_vectors import SR_FUNCTION_VECTOR_GENERATOR_VERSION
from armport.sr_verify_fn import (
    SrFunctionIntercept, SrFunctionHttpClient, load_function_candidates,
    encode_function_batch, add_target_fault_guards,
    SR_FUNCTION_INPUT_MAGIC, SR_FUNCTION_ABI_VERSION,
    SR_FUNCTION_GENERATED_CONTENT, SR_FUNCTION_GUARD_CONTENT,
    SR_FUNCTION_INPUT_PROFILES,
    SR_FUNCTION_MAX_OUTPUT_BYTES,
    parse_function_output,
)
try:
    from .sr_function_pilot_run import spec, load_blocks, target_bindings, compare_batches, first_comparison_difference
except ImportError:
    from sr_function_pilot_run import spec, load_blocks, target_bindings, compare_batches, first_comparison_difference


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


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--input", type=Path, required=True)
    parser.add_argument("--library", required=True, metavar="NAME:PACKETS:EMIT:TARGET_LINK:COVERAGE")
    parser.add_argument("--prelinked-dir", type=Path, required=True)
    parser.add_argument("--target-runner", type=Path, required=True)
    parser.add_argument("--source", action="store_true")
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
    parser.add_argument('--input-profile',choices=tuple(SR_FUNCTION_INPUT_PROFILES),
                        help='explicit diagnostic fixture selection after retained-byte validation')
    parser.add_argument('--synthetic-call-links', action='store_true',
                        help='refresh source-proved A32 synthesized links after exact retained validation')
    parser.add_argument('--max-output-bytes',type=int,
                        help='explicit diagnostic resource-budget refresh after exact retained-byte validation')
    parser.add_argument("--endpoint", default="http://192.168.172.153:49321")
    parser.add_argument("--cache", type=Path, default=Path("armport-workspace/cache/sr-function-results"))
    parser.add_argument("-o", "--output-dir", type=Path, required=True)
    args = parser.parse_args()
    if args.max_output_bytes is not None and not 96 <= args.max_output_bytes <= SR_FUNCTION_MAX_OUTPUT_BYTES:
        parser.error('output budget must be 96..67108864 bytes')
    if args.output_dir.exists():
        parser.error("new diagnostic namespace required")
    args.output_dir.mkdir(parents=True)
    name, packets, emit, target_link, coverage = spec(args.library)
    raw = bytearray(load_retained_coverage_input(args.input))
    header = struct.unpack_from("<16I2Q12I", raw)
    candidates = load_function_candidates(library=name, packets=packets, emit_library_dir=emit)
    matches = [c for c in candidates if c.entry == header[9]]
    if len(matches) != 1:
        raise InputError("failure input primary function is not unique")
    candidate = matches[0]
    packet = next(p for p in read_jsonl(packets) if p["function_id"] == candidate.function_id)
    source, _ = saved_batch_bindings(raw, candidate)
    original_stack_bytes = header[23] - header[22]
    batch = build_real_batch(candidate, packet, pages=load_prelinked_pages(args.prelinked_dir, stack_bytes=original_stack_bytes),
                             intercepts=source, vector_seed=header[16], first_vector_index=header[17],
                             vector_count=header[12], max_events_per_vector=header[26], stack_bytes=original_stack_bytes)
    batch = replace(batch, input_profile=saved_input_profile(header))
    batch = replace(batch, max_output_bytes=header[27])
    repaired_returns = batch.call_returns
    if args.refresh_call_returns or args.source_only:
        retained_returns = struct.unpack_from('<' + str(header[15]) + 'I', raw, header[20])
        # A retained native-owner composition has qualified helper return
        # sites outside the primary owner. Source-only diagnosis preserves
        # those declarations byte-for-byte; it never claims qualification.
        batch = replace(batch, call_returns=retained_returns)
    struct.pack_into("<I", raw, 5*4, SR_FUNCTION_VECTOR_GENERATOR_VERSION)
    if encode_function_batch(batch) != raw:
        raise InputError("failure input differs beyond declared generator version")
    if args.synthetic_call_links:
        # Keep helper declarations from the exact retained batch. Add only
        # the current owner's newly source-proved architectural link sites.
        batch = replace(batch, call_returns=tuple(sorted(set(batch.call_returns) | set(
            source_call_returns(candidate, packet, synthetic_call_links=True)))))
        repaired_returns = batch.call_returns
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
    (args.output_dir / "replay-input.bin").write_bytes(raw)
    if args.source_only:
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
        write_json(args.output_dir / "source-diagnostic-summary.json", summary)
        print("sr-b3-source-diagnostic=%s status=%s vectors=%s hits=%s promotion=0/%s" % (
            summary['decision'], result.status, result.vector_runs, int(hit), len(candidate.exact_pc_values)))
        return 0 if summary['decision'] == 'REPRODUCED' else 2
    runner = NativeFunctionTargetRunner(args.target_runner)
    boundaries = load_target_boundaries(args.prelinked_dir, target_link)
    maps = load_target_map_index(emit)
    blocks = load_blocks(coverage / "coverage-map.jsonl.gz")[candidate.function_id]
    summary = {"scope": "diagnostic_only", "vector_generator_version": SR_FUNCTION_VECTOR_GENERATOR_VERSION,
               "call_returns_refreshed": args.refresh_call_returns,
               "original_generator_version": header[5], "exact_pcs_planned": len(candidate.exact_pc_values),
               "stack_fixture": stack_plan, "original_stack_bytes": original_stack_bytes,
               "exact_pcs_promoted": 0, "source_validation": "NOT_RUN"}
    if args.synthetic_call_links:
        from armport.sr_b3 import SYNTHETIC_CALL_LINK_POLICY
        summary['synthetic_call_link_policy'] = SYNTHETIC_CALL_LINK_POLICY
    for label, path in (("coverage", coverage / "coverage-intercept.so"),
                        ("product", target_link / "product-intercept.so")):
        image = SrProductFunctionImage(path, emit / "entries.jsonl", runner)
        try:
            image.configure(candidate.function_id)
            entry, bindings = target_bindings(image, candidate, packet, source, boundaries,
                maps.transfers.get(candidate.function_id, ()), args.prelinked_dir, emit)
            pc_map = () if label == "coverage" else bind_target_pc_map(maps,
                image.primary_by_function[candidate.function_id].symbol, entry,
                source_fault_alignments(packet, candidate.entry,
                    page_contents={p.guest_address:p.contents for p in batch.pages if p.contents is not None}))
            if label == "coverage":
                counters = SrCoverageCounters(image.native_library, blocks)
                counters.reset()
            result = runner.execute(raw, function_entry=entry, intercepts=bindings, pc_map=pc_map)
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
                    result = runner.execute(encoded, function_entry=entry, intercepts=bindings, pc_map=pc_map)
                (args.output_dir / "source-input.bin").write_bytes(encoded)
                client = SrFunctionHttpClient(args.endpoint, os.environ["ARMPORT_TOKEN"], args.cache, cache_read_policy="fresh")
                expected, hit, seconds = client.execute(encoded, run_label="sr-b3-retained-failure-replay")
                differences = compare_batches(expected, result)
                passed = expected.status == result.status == 0 and expected.vector_runs == batch.vector_count and not differences
                summary["source_validation"] = "PASS" if passed else "FAIL"
                summary["source"] = {"status":expected.status, "vectors":expected.vector_runs,
                                     "cache_hit":hit, "seconds":round(seconds, 6), "differences":differences,
                                     "first_difference":first_comparison_difference(expected, result) if differences else None}
                summary["decision"] = "PASS" if passed else "FAIL"
        finally:
            image.restore()
    summary.setdefault("decision", "PASS")
    write_json(args.output_dir / "failure-replay-summary.json", summary)
    print(f"sr-b3-failure-replay={summary['decision']} source={summary['source_validation']} "
          f"coverage_status={summary['coverage']['status']} product_status={summary.get('product',{}).get('status','NOT_RUN')} "
          f"blocks={summary.get('covered_blocks',0)}/{len(blocks)} exact_pc_promotion=0/{len(candidate.exact_pc_values)}")
    return 0 if summary["decision"] == "PASS" else 2


if __name__ == "__main__":
    raise SystemExit(main())

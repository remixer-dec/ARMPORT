#!/usr/bin/env python3
"""Compare retained and rebuilt local B3 runners without remote promotion."""

from __future__ import annotations

import argparse
from dataclasses import replace
from pathlib import Path
import time

from armport.io import write_json
from armport.sr_b3 import (
    load_prelinked_pages, RETURN_SENTINEL, STACK_LOW, STACK_HIGH, HEAP_LOW, HEAP_HIGH,
)
from armport.sr_target_fn import (
    NativeFunctionTargetRunner, SrTargetIntercept, SrTargetPcRange, build_native_function_target,
)
from armport.sr_function_abi import (
    SrFunctionIntercept, SrFunctionPage, SR_FUNCTION_INTERCEPT_SENTINEL,
)
from armport.sr_verify_fn import SrFunctionBatch, encode_function_batch
try:
    from .sr_function_worker_canary import canaries, FUNCTION_PAGE, TARGET, IMPORT
except ImportError:
    from sr_function_worker_canary import canaries, FUNCTION_PAGE, TARGET, IMPORT


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--baseline-runner", type=Path, required=True)
    parser.add_argument("--prelinked-dir", type=Path, required=True)
    parser.add_argument("--iterations", type=int, default=12)
    parser.add_argument("-o", "--output-dir", type=Path, required=True)
    args = parser.parse_args()
    if not 1 <= args.iterations <= 128:
        parser.error("iterations must be 1..128")
    if args.output_dir.exists():
        parser.error("new output namespace required")
    args.output_dir.mkdir(parents=True)
    fixture = Path(__file__).resolve().parents[1] / "tests/fixtures/sr_function_target_fixture.S"
    rebuilt = build_native_function_target(
        args.output_dir / "function-target-benchmark.so", extra_sources=(fixture,),
    )
    old = NativeFunctionTargetRunner(args.baseline_runner)
    new = NativeFunctionTargetRunner(rebuilt)
    address = new.symbol_address
    cases = []
    for label, raw, _ in canaries():
        bindings = []
        if label in {"call", "tail"}:
            bindings.append(SrTargetIntercept(address("sr_target_fixture_function_stub"), TARGET, 1, TARGET))
        if label == "svc-import":
            bindings.extend((
                SrTargetIntercept(address("sr_target_fixture_svc_stub"), FUNCTION_PAGE + 4, 3,
                                  FUNCTION_PAGE + 4, resume_address=FUNCTION_PAGE + 8,
                                  caller_return_address=address("sr_target_fixture_svc_call_return")),
                SrTargetIntercept(address("sr_target_fixture_import_stub"), IMPORT, 2, IMPORT),
            ))
        symbol = "sr_target_fixture_" + {"svc-import": "svc_import"}.get(label, label)
        cases.append((label, raw, address(symbol), tuple(sorted(bindings, key=lambda x:x.host_address)), ()))
    pages = load_prelinked_pages(args.prelinked_dir)
    full = SrFunctionBatch(
        1, FUNCTION_PAGE, FUNCTION_PAGE, FUNCTION_PAGE + 8, RETURN_SENTINEL,
        1, 0, 3, pages,
        (SrFunctionIntercept(RETURN_SENTINEL, 1, SR_FUNCTION_INTERCEPT_SENTINEL, RETURN_SENTINEL),),
        (), STACK_LOW, STACK_HIGH, HEAP_LOW, HEAP_HIGH, max_events_per_vector=32768,
    )
    full_raw = encode_function_batch(full)
    entry = address("sr_target_fixture_return")
    cases.append(("full-image-multivector", full_raw, entry, (), ()))
    guarded = replace(full, pages=tuple(sorted((*pages, SrFunctionPage(
        0xE9DB_C000, None, size=4096, permissions=0, guard=True,
    )), key=lambda x:x.guest_address)))
    cases.append(("full-image-guard", encode_function_batch(guarded), entry, (), ()))
    calls = replace(full, vector_count=1,
        intercepts=tuple(sorted((*full.intercepts, SrFunctionIntercept(TARGET, 1, 1, TARGET)),
                                key=lambda item:(item.guest_address,item.intercept_kind))),
        call_returns=(FUNCTION_PAGE+8,))
    cases.append(("full-image-512-calls", encode_function_batch(calls),
                  address("sr_target_fixture_many_calls"),
                  (SrTargetIntercept(address("sr_target_fixture_function_stub"), TARGET, 1, TARGET),), ()))
    access = address("sr_target_fixture_write_guest_access")
    # Controlled synthetic permission probes replace these three fixture
    # pages in memory only; the canonical prelinked files are never edited.
    permission_pages = tuple(page for page in pages
                             if not 0x14002000 <= page.guest_address < 0x14005000)
    for permissions, guard in ((1, False), (3, False), (0, True)):
        memory = replace(full, pages=tuple(sorted((*permission_pages,
            SrFunctionPage(0x14002000, bytes(4096), permissions=1),
            SrFunctionPage(0x14003000, None if guard else bytes(4096),
                           size=4096, permissions=permissions, guard=guard),
            SrFunctionPage(0x14004000, bytes(4096), permissions=3),
        ), key=lambda x:x.guest_address)))
        cases.append((f"full-image-permissions-{permissions}", encode_function_batch(memory),
                      address("sr_target_fixture_write_guest"), (),
                      (SrTargetPcRange(access, access + 4, FUNCTION_PAGE + 4),)))
    for label, raw, entry, bindings, pc_map in cases:
        before = old.execute(raw, function_entry=entry, intercepts=bindings, pc_map=pc_map)
        after = new.execute(bytearray(raw), function_entry=entry, intercepts=bindings, pc_map=pc_map)
        if (before.status != 0 or before.vector_runs == 0 or
            replace(before, elapsed_nanoseconds=0) != replace(after, elapsed_nanoseconds=0)):
            raise SystemExit(f"sr-b3-preparation=FAIL shape={label}")
    # Timing one-vector full-image preparation isolates mapping/restoration
    # costs while preserving the real descriptor and generator boundaries.
    full_raw = encode_function_batch(replace(full, vector_count=1))
    entry = address("sr_target_fixture_return")
    timings = {}
    for label, runner in (("baseline", old), ("optimized", new)):
        encoded = bytearray(full_raw)
        start = time.monotonic()
        native = 0.0
        for _ in range(args.iterations):
            result = runner.execute(encoded, function_entry=entry, intercepts=())
            if result.status != 0 or result.vector_runs != 1:
                raise SystemExit(f"sr-b3-preparation=FAIL timing={label}")
            native += result.elapsed_nanoseconds / 1e9
        timings[label] = {"wall_seconds": time.monotonic() - start, "native_seconds": native}
    event_timings = {}
    _, event_raw, event_entry, event_bindings, _ = next(c for c in cases if c[0] == "full-image-512-calls")
    for label, runner in (("baseline", old), ("optimized", new)):
        native = 0.0
        for _ in range(args.iterations):
            result = runner.execute(bytearray(event_raw), function_entry=event_entry, intercepts=event_bindings)
            if result.status != 0 or result.vector_runs != 1:
                raise SystemExit(f"sr-b3-preparation=FAIL event_timing={label}")
            native += result.elapsed_nanoseconds / 1e9
        event_timings[label] = native
    summary = {
        "decision": "PASS", "shapes": len(cases), "iterations": args.iterations,
        "page_records": len(pages), "timings": timings,
        "native_speedup": timings["baseline"]["native_seconds"] / timings["optimized"]["native_seconds"],
        "production_promotion": False,
        "event_native_seconds": event_timings,
        "event_native_speedup": event_timings["baseline"] / event_timings["optimized"],
    }
    write_json(args.output_dir / "preparation-summary.json", summary)
    print(f"sr-b3-preparation=PASS shapes={len(cases)} pages={len(pages)} iterations={args.iterations} "
          f"baseline_native_seconds={timings['baseline']['native_seconds']:.3f} "
          f"optimized_native_seconds={timings['optimized']['native_seconds']:.3f} "
          f"native_speedup={summary['native_speedup']:.3f}x "
          f"event_native_speedup={summary['event_native_speedup']:.3f}x promotion=NONE")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

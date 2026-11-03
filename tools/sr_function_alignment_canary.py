#!/usr/bin/env python3
"""Compare NEON fault alignment against fresh native ARM32 execution."""

from __future__ import annotations

import argparse
import os
import sys
import tempfile
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from armport.io import write_json
from armport.progress_reporting import ProgressReporter
from armport.sr_b3 import source_fault_alignments
from armport.sr_target_fn import NativeFunctionTargetRunner, SrTargetPcRange, build_native_function_target
from armport.sr_verify_fn import (
    SR_FUNCTION_INTERCEPT_SENTINEL, SrFunctionHttpClient, SrFunctionIntercept,
)
if __package__:
    from .sr_function_pilot_run import compare_batches, first_comparison_difference
    from .sr_function_worker_canary import FUNCTION_PAGE, SENTINEL, batch
else:
    from sr_function_pilot_run import compare_batches, first_comparison_difference
    from sr_function_worker_canary import FUNCTION_PAGE, SENTINEL, batch


def cases() -> tuple[tuple[str, str, int], ...]:
    """Multiple-register and lane forms, load/store, standard/explicit alignment."""
    values = []
    for operation in ("load", "store"):
        load_bit = 1 << 21 if operation == "load" else 0
        multi = (0xF42462AD & ~((15 << 16) | (1 << 21) | 0x30)) | (2 << 16) | load_bit
        for size in range(4):
            word = (multi & ~(3 << 6)) | (size << 6)
            values.append((f"{operation}-multiple-{8 << size}-standard", operation, word))
        for alignment in (8, 16, 32):
            word = multi | ({8: 1, 16: 2, 32: 3}[alignment] << 4)
            values.append((f"{operation}-multiple-align-{alignment}", operation, word))
        lane = (0xF4EE383F & ~((15 << 16) | (1 << 21) | (3 << 10) | 0xF0)) | (2 << 16) | load_bit
        for size in range(3):
            values.append((f"{operation}-lane-{8 << size}-standard", operation, lane | (size << 10)))
        values.append((f"{operation}-lane-align-2", operation, lane | (1 << 10) | 0x10))
        values.append((f"{operation}-lane-align-4", operation, lane | (2 << 10) | 0x30))
    return tuple(values)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--endpoint", default=os.environ.get("ARMPORT_ENDPOINT"))
    parser.add_argument("--auth-token-env", default="ARMPORT_TOKEN")
    parser.add_argument("--cache", type=Path, required=True)
    parser.add_argument("--workers", type=int, default=4)
    parser.add_argument("--progress-server", default=os.environ.get("LOG_SERVER", "http://192.168.64.1:8765"))
    parser.add_argument("-o", "--output-dir", type=Path, required=True)
    args = parser.parse_args()
    token = os.environ.get(args.auth_token_env)
    if not token:
        raise SystemExit(f"missing {args.auth_token_env}")
    if args.output_dir.exists() and any(args.output_dir.iterdir()):
        raise SystemExit("output namespace is not empty")
    client = SrFunctionHttpClient(args.endpoint, token, args.cache, cache_read_policy="fresh")
    if not 1 <= args.workers <= client.max_concurrency:
        raise SystemExit("workers exceed advertised capacity")
    reporter = ProgressReporter(script_name="sr-function-alignment-canary", server=args.progress_server)
    sentinel = SrFunctionIntercept(SENTINEL, 1, SR_FUNCTION_INTERCEPT_SENTINEL, SENTINEL)
    summaries = []
    fixture = Path(__file__).resolve().parents[1] / "tests/fixtures/sr_function_target_fixture.S"
    with tempfile.TemporaryDirectory(prefix="sr-alignment-") as raw:
        runner = NativeFunctionTargetRunner(build_native_function_target(
            Path(raw) / "runner.so", extra_sources=(fixture,),
        ))
        prepared = []
        for index, (label, operation, word) in enumerate(cases()):
            code = bytes.fromhex("0020e0e3") + word.to_bytes(4, "little") + bytes.fromhex("1eff2fe1")
            encoded = batch(100 + index, code, (sentinel,))
            packet = {"source_isa": "arm", "instructions": [{
                "mnemonic": "vld1" if operation == "load" else "vst1", "offset": 4, "size": 4,
            }]}
            alignment = source_fault_alignments(
                packet, FUNCTION_PAGE, page_contents={FUNCTION_PAGE: code + bytes(4096 - len(code))},
            ).get(FUNCTION_PAGE + 4, 1)
            symbol = "sr_target_fixture_structure_fault_" + operation
            access = runner.symbol_address(symbol + "_access")
            target = runner.execute(
                encoded, function_entry=runner.symbol_address(symbol), intercepts=(),
                pc_map=(SrTargetPcRange(access, access + 4, FUNCTION_PAGE + 4, alignment),),
            )
            prepared.append((label, encoded, target, alignment))
        # Source processes are independent. Local execution stays serialized
        # because the native runner owns one process-global guest window.
        with ThreadPoolExecutor(max_workers=args.workers) as pool:
            futures = [pool.submit(client.execute, encoded, run_label="sr-align-" + label)
                       for label, encoded, _, _ in prepared]
            for index, ((label, _, target, alignment), future) in enumerate(zip(prepared, futures), 1):
                try:
                    source, hit, seconds = future.result()
                except Exception as failure:
                    summaries.append({
                        "case": label, "decision": "FAIL", "stage": "source",
                        "error_type": type(failure).__name__, "message": str(failure),
                        "vectors": 0, "differences": 0, "cache_hit": False,
                    })
                    for pending in futures[index:]:
                        pending.cancel()
                    break
                differences = compare_batches(source, target)
                passed = source.status == target.status == 0 and source.vector_runs == target.vector_runs == 8 and differences == 0
                record = {"case": label, "alignment": alignment, "decision": "PASS" if passed else "FAIL",
                          "vectors": source.vector_runs, "differences": differences, "cache_hit": hit,
                          "seconds": round(seconds, 6)}
                if differences:
                    record["first_difference"] = first_comparison_difference(source, target)
                summaries.append(record)
                reporter.report(stage="sr-b3-alignment", phase="compare", items_completed=index,
                                items_total=len(prepared), cpus_total=args.workers)
                if not passed:
                    for pending in futures[index:]:
                        pending.cancel()
                    break
    decision = "PASS" if len(summaries) == len(cases()) and all(r["decision"] == "PASS" for r in summaries) else "FAIL"
    args.output_dir.mkdir(parents=True, exist_ok=True)
    write_json(args.output_dir / "alignment-summary.json", {
        "decision": decision, "cases": summaries, "cases_planned": len(cases()),
        "vectors": sum(r["vectors"] for r in summaries), "cache_hits": sum(r["cache_hit"] for r in summaries),
    })
    print(f"sr-b3-alignment={decision} cases={len(summaries)}/{len(cases())} vectors={sum(r['vectors'] for r in summaries)} cache_hits={sum(r['cache_hit'] for r in summaries)}")
    return 0 if decision == "PASS" else 2


if __name__ == "__main__":
    sys.exit(main())

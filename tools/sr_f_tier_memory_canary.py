#!/usr/bin/env python3
"""Stress bounded SR-A9 publisher memory, without native-PC promotion."""

import argparse
from concurrent.futures import ProcessPoolExecutor, as_completed
import gc
import multiprocessing
from pathlib import Path
import resource

from armport.io import write_json
from armport.progress_reporting import ProgressReporter
from armport.sr_f_tier import (
    _ExactPcEvidence, _ExactPcWork, _initialize_exact_pc_worker,
    _render_exact_pc_worker_batch,
)
from armport.sr_function import product_registry
from armport.sr_template_core import TemplateInstance


def memory_probe(iterations):
    from armport import sr_f_tier
    instance = TemplateInstance("A32", bytes.fromhex("000a90ed"), None,
                                {"base_mnemonic": "vldr"}, "libfmodex.so")
    evidence = _ExactPcEvidence("a7", instance, "qualified", None, "", 64)
    _initialize_exact_pc_worker(product_registry(), (evidence,))
    baseline = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
    for start in range(0, iterations, 64):
        work = tuple(_ExactPcWork("libfmodex.so", index * 4, "A32", 4,
                                  0x14001000 + index * 4, 0)
                     for index in range(start, min(start + 64, iterations)))
        _render_exact_pc_worker_batch(work)
    return {"iterations": iterations, "gc_enabled": gc.isenabled(),
            "cache_entries": len(sr_f_tier._EXACT_PC_WORKER_ENCODING_CACHE),
            "peak_growth_mib": round((resource.getrusage(resource.RUSAGE_SELF).ru_maxrss - baseline) / 1024, 3)}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--iterations", type=int, default=3072)
    parser.add_argument("--workers", type=int, default=4)
    parser.add_argument("-o", "--output-dir", type=Path, required=True)
    args = parser.parse_args()
    if args.iterations <= 2048 or not 1 <= args.workers <= 4:
        parser.error("use more than 2048 cases per worker and 1-4 workers")
    if args.output_dir.exists():
        parser.error("output namespace already exists")
    args.output_dir.mkdir(parents=True)
    reporter = ProgressReporter(script_name="sr-a9-memory-canary")
    observations = []
    failure = None
    try:
        with ProcessPoolExecutor(max_workers=args.workers,
                                 mp_context=multiprocessing.get_context("fork")) as executor:
            futures = [executor.submit(memory_probe, args.iterations) for _ in range(args.workers)]
            for future in as_completed(futures):
                observations.append(future.result())
                reporter.report({"stage": "sr-a9-memory-canary", "phase": "assembly",
                                 "items_completed": len(observations), "items_total": args.workers})
    except Exception as error:
        failure = type(error).__name__
    decision = "PASS" if failure is None and len(observations) == args.workers and all(
        item["gc_enabled"] and item["cache_entries"] == 2048 for item in observations) else "FAIL"
    report = {"decision": decision, "workers": args.workers,
              "observations": observations, "error_type": failure,
              "production_promotion": False}
    write_json(args.output_dir / "memory-summary.json", report)
    print(f"sr-a9-memory-canary={decision} workers={len(observations)}/{args.workers} "
          f"cases={sum(item['iterations'] for item in observations)} "
          f"peak_growth_mib={max((item['peak_growth_mib'] for item in observations), default=0)} promotion=NONE")
    return 0 if decision == "PASS" else 2


if __name__ == "__main__":
    raise SystemExit(main())

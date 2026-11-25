#!/usr/bin/env python3
"""Check A9 batch encoding against frozen publication and standalone assembly.

This is bounded performance/byte-equivalence diagnostics, not native-PC promotion.
"""

from __future__ import annotations

import argparse
from collections import Counter
from concurrent.futures import ProcessPoolExecutor
import multiprocessing
from pathlib import Path
import subprocess
import time
from unittest.mock import patch

from armport.io import read_json, read_jsonl, write_json
from armport.sr_product import LEGACY_PROFILE, load_product_profile, product_image_bases
from armport.sr_f_tier import (
    _EncodingCache, _ExactPcEvidence, _ExactPcWork,
    _initialize_exact_pc_worker, _render_exact_pc_batch,
    _render_exact_pc_work, _render_exact_pc_worker_batch,
)
from armport.sr_function import product_registry
from armport.sr_range_optimizer import RangeOptimizerTemplateRegistry
from armport.sr_template_core import TemplateInstance


def instance_key(record):
    key = record.get("instance", record.get("instance_key"))
    return record["library"], key["isa"], key["encoding"], key["it_cond"]


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--publication", type=Path, required=True)
    parser.add_argument("--census", type=Path, action="append", required=True)
    parser.add_argument("--product-profile", type=Path, default=LEGACY_PROFILE)
    parser.add_argument("--per-shape", type=int, default=32)
    parser.add_argument("--workers", type=int, default=4)
    parser.add_argument("-o", "--output-dir", type=Path, required=True)
    args = parser.parse_args()
    if not 1 <= args.per_shape <= 256 or not 1 <= args.workers <= 4:
        parser.error("use 1-256 records per shape and 1-4 workers")
    if args.output_dir.exists():
        parser.error("output namespace already exists")
    summary = read_json(args.publication / "sr-a9-summary.json")
    if summary.get("decision") != "PASS":
        parser.error("publication must have passed its required gates")
    frozen = []
    buckets = Counter()
    seen = set()
    for record in read_jsonl(args.publication / "sr-f-tier-exact-pcs.jsonl.gz"):
        shape = record["qualification_family"], record["isa"], record["status"]
        key = instance_key(record)
        if buckets[shape] < args.per_shape and key not in seen:
            frozen.append(record)
            buckets[shape] += 1
            seen.add(key)
    instances = {}
    for census in args.census:
        for record in read_jsonl(census):
            key = instance_key(record)
            if key in seen:
                instance = TemplateInstance.from_census_record(record)
                if key in instances and instance != instances[key]:
                    parser.error("conflicting census instances")
                instances[key] = instance
    if set(instances) != seen or {r["qualification_family"] for r in frozen} != {"a5", "a6", "a7", "a8"}:
        parser.error("sample must cover every qualification family with bound census facts")
    bases = product_image_bases(load_product_profile(args.product_profile))
    evidence = tuple(_ExactPcEvidence(
        r["qualification_family"], instances[instance_key(r)], r["status"], r["reason"],
        r["qualification_template_hash"], r["vector_count"],
    ) for r in frozen)
    work = tuple(_ExactPcWork(r["library"], r["rva"], r["isa"], r["size"],
                            (bases[r["library"]] + r["rva"]) & 0xFFFFFFFF, i)
                 for i, r in enumerate(frozen))
    registry = RangeOptimizerTemplateRegistry(product_registry(), "v1")
    cache = _EncodingCache()
    started = time.monotonic()
    with patch("armport.sr_target_exec.subprocess.run", wraps=subprocess.run) as launches:
        standalone = tuple(_render_exact_pc_work(w, registry, evidence, cache) for w in work)
    serial_seconds = time.monotonic() - started
    serial_launches = launches.call_count
    started = time.monotonic()
    with patch("armport.sr_target_exec.subprocess.run", wraps=subprocess.run) as launches:
        grouped = _render_exact_pc_batch(work, registry, evidence, _EncodingCache())
    grouped_seconds = time.monotonic() - started
    grouped_launches = launches.call_count
    parallel = []
    started = time.monotonic()
    with ProcessPoolExecutor(max_workers=args.workers,
                             mp_context=multiprocessing.get_context("fork"),
                             initializer=_initialize_exact_pc_worker,
                             initargs=(registry, evidence)) as executor:
        futures = [executor.submit(_render_exact_pc_worker_batch, work[i:i + 64])
                   for i in range(0, len(work), 64)]
        for future in futures:
            parallel.extend(future.result())
    parallel_seconds = time.monotonic() - started
    matches = standalone == tuple(frozen) == grouped == tuple(parallel)
    report = {
        "decision": "PASS" if matches else "FAIL", "records": len(work),
        "shapes": len(buckets), "workers": args.workers,
        "standalone_seconds": round(serial_seconds, 3),
        "grouped_seconds": round(grouped_seconds, 3),
        "parallel_seconds": round(parallel_seconds, 3),
        "standalone_assembler_launches": serial_launches,
        "grouped_assembler_launches": grouped_launches,
        "speedup": round(serial_seconds / grouped_seconds, 3),
        "production_promotion": False,
    }
    args.output_dir.mkdir(parents=True)
    write_json(args.output_dir / "encoding-summary.json", report)
    print(f"sr-a9-encoding={report['decision']} records={len(work)} shapes={len(buckets)} "
          f"assembler_launches={serial_launches}->{grouped_launches} "
          f"standalone_s={serial_seconds:.3f} grouped_s={grouped_seconds:.3f} "
          f"parallel_s={parallel_seconds:.3f} speedup={report['speedup']} promotion=NONE")
    return 0 if matches else 2


if __name__ == "__main__":
    raise SystemExit(main())

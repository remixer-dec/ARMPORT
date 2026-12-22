#!/usr/bin/env python3
"""Run one return-only real SR-B3 function from each product library."""

from __future__ import annotations

import argparse
import os
import sys
from pathlib import Path

from armport.io import read_jsonl, write_json
from armport.sr_b3 import (
    build_real_batch, load_prelinked_pages, packet_index, source_intercepts,
)
from armport.sr_target_fn import NativeFunctionTargetRunner, SrProductFunctionImage, SrTargetIntercept
from armport.sr_function_abi import SR_FUNCTION_INTERCEPT_FUNCTION
from armport.sr_verify_fn import (
    SrFunctionCandidate, SrFunctionHttpClient, add_target_fault_guards,
    compare_function_results, encode_function_batch, load_function_candidates,
)


def parser() -> argparse.ArgumentParser:
    value = argparse.ArgumentParser(description=__doc__)
    value.add_argument("--endpoint", default=os.environ.get("ARMPORT_ENDPOINT"))
    value.add_argument("--auth-token-env", default="ARMPORT_TOKEN")
    value.add_argument("--cache", type=Path, required=True)
    value.add_argument("--prelinked-dir", type=Path, required=True)
    value.add_argument(
        "--target-runner", type=Path,
        help="current generic target runner; defaults to each target-link artifact",
    )
    value.add_argument(
        "--library", action="append", required=True,
        metavar="NAME:PACKETS:EMIT:TARGET_LINK:S_TIER",
    )
    value.add_argument("-o", "--output-dir", type=Path, required=True)
    return value


def spec(raw: str) -> tuple[str, Path, Path, Path, Path]:
    fields = raw.split(":", 4)
    if len(fields) != 5:
        raise SystemExit("library spec needs NAME:PACKETS:EMIT:TARGET_LINK:S_TIER")
    return fields[0], *(Path(value) for value in fields[1:])


def select_return(candidates: tuple[SrFunctionCandidate, ...], packets, s_tier: Path):
    admitted = {str(record["function_id"]) for record in read_jsonl(s_tier)}
    values = [item for item in candidates if item.function_id in admitted]
    for item in sorted(values, key=lambda value: (value.code_size, value.entry)):
        packet = packets[item.function_id]
        if (
            not packet.get("calls") and not packet.get("memory_accesses")
            and not packet.get("has_indirect_control_flow")
            and item.code_size <= 32
        ):
            return item
    raise SystemExit("no return-only S-tier canary function")


def main() -> int:
    args = parser().parse_args()
    token = os.environ.get(args.auth_token_env)
    if not token:
        raise SystemExit(f"missing {args.auth_token_env}")
    if args.output_dir.exists() and any(args.output_dir.iterdir()):
        raise SystemExit(f"output namespace is not empty: {args.output_dir}")
    specs = [spec(raw) for raw in args.library]
    packets = packet_index([item[1] for item in specs])
    pages = load_prelinked_pages(args.prelinked_dir)
    emit_dirs = [item[2] for item in specs]
    client = SrFunctionHttpClient(args.endpoint, token, args.cache, cache_read_policy="fresh")
    results = []
    for ordinal, (name, packet_path, emit, target_link, s_tier) in enumerate(specs):
        candidates = load_function_candidates(library=name, packets=packet_path, emit_library_dir=emit)
        candidate = select_return(candidates, packets, s_tier)
        packet = packets[candidate.function_id]
        intercepts = source_intercepts(
            emit_dirs, args.prelinked_dir,
            active_function_id=candidate.function_id,
            active_entry=candidate.entry,
            packet=packet,
        )
        batch = build_real_batch(
            candidate, packet, pages=pages, intercepts=intercepts,
            vector_seed=0xB300_1000_0000_0000 + ordinal,
        )
        runner = NativeFunctionTargetRunner(
            args.target_runner or target_link / "function-target-runner.so"
        )
        image = SrProductFunctionImage(
            target_link / "product-intercept.so", emit / "entries.jsonl", runner,
        )
        image.configure(candidate.function_id)
        primary = next(item for item in image.entries if (
            item.function_id == candidate.function_id and item.kind == "primary_function_entry"
        ))
        bindings = tuple(sorted((SrTargetIntercept(
            item.host_address, item.guest_address | (1 if item.isa == 2 else 0),
            SR_FUNCTION_INTERCEPT_FUNCTION,
            item.guest_address | (1 if item.isa == 2 else 0),
        ) for item in image.entries if item.function_id != candidate.function_id), key=lambda item: item.host_address))
        discovery_encoded = encode_function_batch(batch)
        discovery = runner.execute(
            discovery_encoded, function_entry=primary.host_address, intercepts=bindings,
        )
        guarded = add_target_fault_guards(batch, discovery)
        encoded = encode_function_batch(guarded)
        target = discovery if guarded is batch else runner.execute(
            encoded, function_entry=primary.host_address, intercepts=bindings,
        )
        source, cache_hit, seconds = client.execute(
            encoded, run_label=f"sr-b3-real-return-{ordinal}",
        )
        image.restore()
        differences = []
        if source.status != 0 or target.status != 0 or source.vector_runs != target.vector_runs:
            differences.append("batch_status")
        for reference, actual in zip(source.results, target.results):
            differences.extend(item.field for item in compare_function_results(reference, actual))
        results.append({
            "library": name,
            "function_id": candidate.function_id,
            "exact_pcs": len(candidate.exact_pc_values),
            "vectors": source.vector_runs,
            "differences": len(differences),
            "cache_hit": cache_hit,
            "source_seconds": round(seconds, 6),
            "decision": "PASS" if not differences and source.vector_runs == 8 else "FAIL",
        })
        if results[-1]["decision"] != "PASS":
            break
    decision = "PASS" if len(results) == len(specs) and all(item["decision"] == "PASS" for item in results) else "FAIL"
    args.output_dir.mkdir(parents=True, exist_ok=True)
    write_json(args.output_dir / "real-canary-summary.json", {
        "schema_version": 1, "decision": decision, "cases": results,
        "vectors": sum(item["vectors"] for item in results),
        "exact_pcs": sum(item["exact_pcs"] for item in results),
    })
    print(
        f"sr-b3-real-canary={decision} cases={sum(item['decision'] == 'PASS' for item in results)}/{len(specs)} "
        f"vectors={sum(item['vectors'] for item in results)} differences={sum(item['differences'] for item in results)}"
    )
    return 0 if decision == "PASS" else 2


if __name__ == "__main__":
    sys.exit(main())

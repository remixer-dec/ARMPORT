#!/usr/bin/env python3
"""Compare architectural undefined faults with fresh native ARM32 execution.

This bounded diagnostic never accepts campaign evidence. Register, memory,
writeback and unconditional-space shapes use the production templates;
all source observations come from the independent phone worker.
"""
from __future__ import annotations

import argparse
import ctypes
import os
from pathlib import Path
import subprocess

from armport.progress_reporting import ProgressReporter
from armport.sr_function import product_registry
from armport.sr_target_fn import NativeFunctionTargetRunner, build_native_function_target
from armport.sr_template_core import TemplateContext, TemplateInstance
from armport.sr_function_abi import SR_FUNCTION_INTERCEPT_SENTINEL, SrFunctionIntercept
from armport.sr_verify_fn import SrFunctionHttpClient, compare_function_results
from armport.io import write_json
try:
    from .sr_function_worker_canary import FUNCTION_PAGE, SENTINEL, batch
except ImportError:
    from sr_function_worker_canary import FUNCTION_PAGE, SENTINEL, batch


def fixtures():
    shapes = (
        ("ldcl-writeback", "0201f0ec", "ldcl"),
        ("stc-writeback", "020020ed", "stc"),
        ("mrc", "100010ee", "mrc"),
        ("mcr", "100100ee", "mcr"),
        ("cdp", "000000ee", "cdp"),
        ("mcrr", "000041ec", "mcrr"),
        ("mrrc", "000051ec", "mrrc"),
        ("ldc2l", "0201f0fc", "ldc2l"),
        ("mrc2", "100010fe", "mrc2"),
        ("udf", "f000f0e7", "udf"),
    )
    for label, raw, family in shapes:
        yield label, ((raw, family),)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--endpoint", required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--cache", type=Path, default=Path("armport-workspace/cache/sr-function-results"))
    args = parser.parse_args()
    args.output.mkdir(parents=True, exist_ok=False)
    reporter = ProgressReporter(script_name="SR guest undefined canary")
    values = tuple(fixtures())
    registry = product_registry()
    assembly = [".arch armv8-a", ".text"]
    for index, (_, instructions) in enumerate(values):
        assembly.extend((".p2align 2", f".global undefined_{index}", f"undefined_{index}:", "nop"))
        for offset, (raw, family) in enumerate(instructions):
            instance = TemplateInstance("A32", bytes.fromhex(raw), None, {"base_mnemonic": family})
            emitted = registry.emit(instance, TemplateContext.create(index * 4 + offset,
                                    guest_pc=FUNCTION_PAGE + offset * 4))
            if emitted.trap_code is not None:
                raise RuntimeError("diagnostic instruction has no production template")
            assembly.extend(emitted.lines)
    source = args.output / "target.S"
    source.write_text("\n".join(assembly) + "\n")
    product = args.output / "target.so"
    subprocess.run(["gcc", "-shared", "-fPIC", "-nostdlib", "-Wl,-Bsymbolic,--build-id=none",
                    str(source), "-o", str(product)], check=True)
    image = ctypes.CDLL(str(product.resolve()))
    runner = NativeFunctionTargetRunner(build_native_function_target(args.output / "runner.so"))
    client = SrFunctionHttpClient(args.endpoint, os.environ["ARMPORT_TOKEN"], args.cache,
                                  cache_read_policy="fresh")
    sentinel = SrFunctionIntercept(SENTINEL, 1, SR_FUNCTION_INTERCEPT_SENTINEL, SENTINEL)
    vectors = 0
    for index, (label, instructions) in enumerate(values):
        reporter.report_work(phase="Guest undefined faults", completed=index, total=len(values))
        encoded = batch(0x802100 + index,
                        b"".join(bytes.fromhex(raw) for raw, _ in instructions), (sentinel,))
        (args.output / (label + ".bin")).write_bytes(encoded)
        reference, hit, _ = client.execute(encoded, run_label="undefined-" + label, force_fresh=True)
        address = int(ctypes.cast(getattr(image, f"undefined_{index}"), ctypes.c_void_p).value)
        actual = runner.execute(encoded, function_entry=address, intercepts=())
        details = [difference
                   for expected, observed in zip(reference.results, actual.results)
                   for difference in compare_function_results(expected, observed)]
        differences = len(details)
        passed = (reference.status == actual.status == 0 and not hit and
                  reference.vector_runs == actual.vector_runs == 8 and differences == 0)
        write_json(args.output / (label + "-result.json"), dict(decision="PASS" if passed else "STOP",
            source_status=reference.status, target_status=actual.status, differences=differences,
            source_vectors=reference.vector_runs, target_vectors=actual.vector_runs, cache_hit=hit,
            differences_detail=[dict(field=d.field, vector=d.vector_index,
                reference=repr(d.reference)[:512], target=repr(d.target)[:512])
                for d in details[:12]]))
        print(f"{label} decision={'PASS' if passed else 'STOP'} vectors={reference.vector_runs} differences={differences}", flush=True)
        if not passed:
            return 1
        vectors += reference.vector_runs
    reporter.report_work(phase="Guest undefined faults", completed=len(values), total=len(values))
    print(f"decision=PASS shapes={len(values)} fresh_vectors={vectors} campaign_promoted_pcs=0", flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

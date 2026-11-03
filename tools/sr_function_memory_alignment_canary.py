#!/usr/bin/env python3
"""Compare actual memory templates with native ARM32 on mapped alignment cases."""

from __future__ import annotations

import argparse
import os
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from armport.io import write_json
from armport.progress_reporting import ProgressReporter
from armport.sr_target_fn import NativeFunctionTargetRunner, SrTargetPcRange, build_native_function_target
from armport.sr_template_core import TemplateContext, TemplateInstance
from armport.sr_template_core import TemplateResult
from armport.sr_templates_ctl import control_template, emit_residual
from armport.sr_templates_fp import emit_fp
from armport.sr_templates_mem import emit_memory
from armport.sr_verify_fn import SrFunctionHttpClient, SrFunctionIntercept, SR_FUNCTION_INTERCEPT_SENTINEL
from tools.sr_function_worker_canary import FUNCTION_PAGE, HEAP, SENTINEL, batch
from tools.sr_function_pilot_run import compare_batches, first_comparison_difference


def instruction_cases():
    values = [
        ("vldr-s", "vldr", 0xED920A00, 4), ("vstr-s", "vstr", 0xED820A00, 4),
        ("vldr-d", "vldr", 0xED920B00, 4), ("vstr-d", "vstr", 0xED820B00, 4),
        ("vldmia-s", "vldmia", 0xECB20A02, 4), ("vstmia-s", "vstmia", 0xECA20A02, 4),
        ("vldmia-d", "vldmia", 0xECB20B04, 4), ("vstmia-d", "vstmia", 0xECA20B04, 4),
        ("vldmdb-s", "vldmdb", 0xED320A02, 4), ("vstmdb-s", "vstmdb", 0xED220A02, 4),
        ("vldmdb-d", "vldmdb", 0xED320B04, 4), ("vstmdb-d", "vstmdb", 0xED220B04, 4),
        ("vpush-s-sp", "vpush", 0xED2D0A02, 4), ("vpop-s-sp", "vpop", 0xECBD0A02, 4),
        ("vpush-d-sp", "vpush", 0xED2D0B04, 4), ("vpop-d-sp", "vpop", 0xECBD0B04, 4),
        ("fldmiax", "fldmiax", 0xEC920B05, 4), ("fstmiax", "fstmiax", 0xEC820B05, 4),
        ("ldrd", "ldrd", 0xE1C200D0, 4), ("strd", "strd", 0xE1C200F0, 4),
        ("ldmia", "ldm", 0xE8B20003, 4), ("stmia", "stm", 0xE8A20003, 4),
        ("ldmib", "ldmib", 0xE9B20003, 4), ("stmib", "stmib", 0xE9A20003, 4),
        ("ldmda", "ldmda", 0xE8320003, 4), ("stmda", "stmda", 0xE8220003, 4),
        ("ldmdb", "ldmdb", 0xE9320003, 4), ("stmdb", "stmdb", 0xE9220003, 4),
        ("push-sp", "push", 0xE92D0003, 4), ("pop-sp", "pop", 0xE8BD0003, 4),
        # Negative-only PC-load probes. Aligned transfers belong to A8's
        # control oracle; here faults must precede restoration and transfer.
        ("pc-ldmia", "ldm", 0xE8B28003, 4), ("pc-ldmib", "ldmib", 0xE9B28003, 4),
        ("pc-ldmda", "ldmda", 0xE8328003, 4), ("pc-ldmdb", "ldmdb", 0xE9328003, 4),
        ("pc-pop-sp", "pop", 0xE8BD8003, 4),
        ("ldrex", "ldrex", 0xE1920F9F, 4), ("ldrexh", "ldrexh", 0xE1F20F9F, 2),
        ("ldrexd", "ldrexd", 0xE1B20F9F, 8),
        ("strex", "strex", 0xE1823F90, 4), ("strexh", "strexh", 0xE1E23F90, 2),
        ("strexd", "strexd", 0xE1A23F90, 8),
    ]
    for name, word, alignment in (
        ("multiple-no-hint", 0xF422628D, 1), ("multiple-hint8", 0xF422629D, 8),
        ("multiple-hint16", 0xF42262AD, 16), ("multiple-hint32", 0xF42262BD, 32),
        ("lane-no-hint", 0xF4E2380F, 1), ("lane-hint4", 0xF4E2383F, 4),
        ("two-lane-no-hint", 0xF4A2898F, 1), ("two-lane-hint8", 0xF4A2899F, 8),
    ):
        for store in (False, True):
            values.append((name + ("-store" if store else "-load"), "vst2" if store and name.startswith("two-")
                           else "vld2" if name.startswith("two-") else "vst1" if store else "vld1",
                           word & ~(1 << 21) if store else word, alignment))
    return tuple(values)


def case_offsets(name):
    return (1, 2, 3) if name.startswith("pc-") else (0, 1, 2, 4, 8, 16, 32)


def mov_half(value, *, high=False):
    return ((0xE3402000 if high else 0xE3002000) | ((value & 0xF000) << 4) | (value & 0xFFF)).to_bytes(4, "little")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--endpoint", default=os.environ.get("ARMPORT_ENDPOINT"))
    parser.add_argument("--auth-token-env", default="ARMPORT_TOKEN")
    parser.add_argument("--cache", type=Path, required=True)
    parser.add_argument("--workers", type=int, default=4)
    parser.add_argument("--progress-server", default=os.environ.get("LOG_SERVER", "http://192.168.64.1:8765"))
    parser.add_argument("-o", "--output-dir", type=Path, required=True)
    args = parser.parse_args()
    if args.output_dir.exists() and any(args.output_dir.iterdir()):
        raise SystemExit("output namespace is not empty")
    args.output_dir.mkdir(parents=True, exist_ok=True)
    summaries = []
    planned = sum(len(case_offsets(name)) for name, *_ in instruction_cases())
    reporter = ProgressReporter(script_name="sr-memory-alignment", server=args.progress_server)
    try:
        client = SrFunctionHttpClient(args.endpoint, os.environ[args.auth_token_env], args.cache, cache_read_policy="fresh")
        if not 1 <= args.workers <= client.max_concurrency:
            raise ValueError("workers exceed advertised capacity")
        assembly = [".arch armv8-a", ".text"]
        prepared = []
        sentinel = SrFunctionIntercept(SENTINEL, 1, SR_FUNCTION_INTERCEPT_SENTINEL, SENTINEL)
        for name, mnemonic, word, alignment in instruction_cases():
            for offset in case_offsets(name):
                index = len(prepared)
                address = HEAP + 0x100 + offset
                instruction = word.to_bytes(4, "little")
                instance = TemplateInstance("A32", instruction, None,
                                            {"isa": "A32", "base_mnemonic": mnemonic}, "fixture.so")
                uses_sp = name.endswith("-sp")
                guest_pc = FUNCTION_PAGE + (12 if uses_sp else 8)
                context = TemplateContext.create(index + 1, guest_pc=guest_pc)
                if name.startswith("pc-"):
                    emitted = TemplateResult(lines=control_template(instance, context).value)
                else:
                    emitted = (emit_residual if mnemonic in ("fldmiax", "fstmiax")
                               else emit_fp if mnemonic.startswith("v") else emit_memory)(instance, context)
                if emitted.trap_code is not None:
                    raise ValueError(f"unsupported canary encoding: {name}")
                symbol = f"sr_alignment_{index}"
                assembly.extend((".p2align 2", f".global {symbol}", f"{symbol}:",
                                 "stp x29, x30, [sp, #-32]!", "mov x29, sp", "str w10, [x29, #16]",
                                 f"movz w2, #{address & 0xffff}", f"movk w2, #{address >> 16}, lsl #16",
                                 *(('mov w27, w2',) if uses_sp else ()),
                                 f".global {symbol}_access", f"{symbol}_access:", *emitted.lines,
                                 f".global {symbol}_end", f"{symbol}_end:",
                                 "ldr w16, [x29, #16]", "ldp x29, x30, [sp], #32", "ret"))
                code = mov_half(address & 0xffff) + mov_half(address >> 16, high=True)
                if uses_sp:
                    code += (0xE1A0D002).to_bytes(4, "little")
                code += instruction + bytes.fromhex("1eff2fe1")
                encoded = batch(1000 + index, code, (sentinel,))
                prepared.append((name + f"-offset{offset}", symbol, encoded, alignment, guest_pc))
        assembly.append('.section .note.GNU-stack,"",%progbits')
        fixture = args.output_dir / "alignment-templates.S"
        fixture.write_text("\n".join(assembly) + "\n")
        runner = NativeFunctionTargetRunner(build_native_function_target(args.output_dir / "runner.so", extra_sources=(fixture,)))
        targets = []
        for name, symbol, encoded, alignment, guest_pc in prepared:
            targets.append(runner.execute(encoded, function_entry=runner.symbol_address(symbol), intercepts=(),
                           pc_map=(SrTargetPcRange(runner.symbol_address(symbol + "_access"),
                                     runner.symbol_address(symbol + "_end"), guest_pc, alignment),)))
        with ThreadPoolExecutor(max_workers=args.workers) as pool:
            stopped = False
            for start in range(0, len(prepared), args.workers):
                group = prepared[start:start + args.workers]
                futures = [pool.submit(client.execute, encoded, run_label="alignment-" + name)
                           for name, _, encoded, _, _ in group]
                try:
                    for offset, ((name, _, encoded, alignment, _), future) in enumerate(zip(group, futures)):
                        index = start + offset
                        source, hit, seconds = future.result()
                        target = targets[index]
                        differences = compare_batches(source, target)
                        passed = source.status == target.status == 0 and source.vector_runs == target.vector_runs == 8 and differences == 0
                        record = {"case": name, "alignment": alignment, "decision": "PASS" if passed else "FAIL",
                                  "vectors": source.vector_runs, "differences": differences, "cache_hit": hit}
                        summaries.append(record)
                        reporter.report(stage="sr-b3-memory-alignment", phase="compare", items_completed=index + 1,
                                        items_total=planned, cpus_total=args.workers)
                        if not passed:
                            record["first_difference"] = first_comparison_difference(source, target)
                            (args.output_dir / "failure-input.bin").write_bytes(encoded)
                            stopped = True
                            break
                except BaseException:
                    for pending in futures:
                        pending.cancel()
                    raise
                if stopped:
                    for pending in futures:
                        pending.cancel()
                    break
    except Exception as failure:
        summaries.append({"decision": "FAIL", "stage": "construction-or-transport", "error_type": type(failure).__name__,
                          "message": str(failure), "vectors": 0, "differences": 0, "cache_hit": False})
    decision = "PASS" if len(summaries) == planned and all(r["decision"] == "PASS" for r in summaries) else "FAIL"
    write_json(args.output_dir / "alignment-summary.json", {"decision": decision, "cases": summaries,
               "cases_planned": planned, "vectors": sum(r["vectors"] for r in summaries),
               "cache_hits": sum(r["cache_hit"] for r in summaries)})
    print(f"sr-b3-memory-alignment={decision} cases={len(summaries)}/{planned} vectors={sum(r['vectors'] for r in summaries)}")
    return 0 if decision == "PASS" else 2


if __name__ == "__main__":
    raise SystemExit(main())
